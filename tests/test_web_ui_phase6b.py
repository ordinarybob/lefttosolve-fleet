"""Phase 6B test suite: Node UI unit tests, HTML/CSS/JS parity checks, and backend contracts."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from lts_fleet import config as cfg_mod, hygiene, profile_sync, service as service_mod, systematize, tray
from lts_fleet.config import CONFIG_FIELD_BOUNDS, MAX_WORKERS, VALID_POOL_EFFORTS, FleetConfig
from lts_fleet.harnesses import dispatch
from lts_fleet.service import FleetService, validate_settings_payload

WEB_DIR = REPO_ROOT / "lts_fleet" / "web"
INDEX_HTML = WEB_DIR / "index.html"
APP_CSS = WEB_DIR / "app.css"
APP_JS = WEB_DIR / "app.js"
GETTING_STARTED_MD = REPO_ROOT / "docs" / "GETTING_STARTED.md"
NODE_TEST_MJS = Path(__file__).resolve().with_name("test_web_ui_phase6b.mjs")


def _make_workspace_config(ws: Path, *, workers: int = 2, harness: str = "codex") -> FleetConfig:
    ws.mkdir(parents=True, exist_ok=True)
    wnames = [chr(ord("a") + i) for i in range(workers)]
    data = {
        "schema_version": 2,
        "github_handle": "testuser",
        "workspace_dir": str(ws),
        "aggressiveness": "balanced",
        "pools": [
            {
                "name": "default",
                "harness": harness,
                "mode": "cli_dispatch" if harness in ("codex", "claude-code", "gemini-cli", "grok-build") else "mcp_attached",
                "workers": workers,
                "worker_names": wnames,
                "tier": "any",
            }
        ],
        "submission": {"mode": "site", "submitters": 1},
        "backend": {"provider": "local", "fallback_local": True, "nodes": [{"id": "local", "transport": "local"}]},
        "hygiene": {"enabled": True, "interval_sec": 60},
    }
    cfg_path = ws / "fleet.config.json"
    cfg_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return FleetConfig(data, cfg_path)


def _strip_css_comments_and_strings(css: str) -> str:
    out: list[str] = []
    i = 0
    n = len(css)
    while i < n:
        ch = css[i]
        nxt = css[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "*":
            end = css.find("*/", i + 2)
            i = n if end == -1 else end + 2
            continue
        if ch in ('"', "'"):
            quote = ch
            i += 1
            while i < n:
                if css[i] == "\\":
                    i += 2
                    continue
                if css[i] == quote:
                    i += 1
                    break
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _extract_media_block(css: str, header_re: str) -> str:
    m = re.search(header_re, css)
    if not m:
        return ""
    start = css.find("{", m.end() - 1)
    if start == -1:
        return ""
    depth = 0
    for idx in range(start, len(css)):
        if css[idx] == "{":
            depth += 1
        elif css[idx] == "}":
            depth -= 1
            if depth == 0:
                return css[start : idx + 1]
    return ""


class _DomParityParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.ids: list[str] = []
        self.stack: list[tuple[str, dict[str, str]]] = []
        self.toast_parent: str | None = None
        self.help_in_label: list[str] = []
        self.inline_styles: list[tuple[str, str]] = []
        self.number_inputs: list[dict[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v if v is not None else "") for k, v in attrs}
        el_id = attr_map.get("id", "")
        if el_id:
            self.ids.append(el_id)
        if el_id == "toast-stack":
            self.toast_parent = self.stack[-1][0] if self.stack else None
        if "style" in attr_map:
            self.inline_styles.append((tag, el_id))
        classes = set(attr_map.get("class", "").split())
        if tag == "button" and "help-tip" in classes:
            if any(pt == "label" for pt, _ in self.stack):
                self.help_in_label.append(attr_map.get("data-help-title", ""))
        if tag == "input" and attr_map.get("type", "").lower() == "number":
            self.number_inputs.append(attr_map)
        if tag not in ("input", "img", "meta", "link", "br", "hr"):
            self.stack.append((tag, attr_map))

    def handle_endtag(self, tag: str) -> None:
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                break


class TestNodeUiSuitePhase6B(unittest.TestCase):
    def test_node_syntax_and_ui_unit_tests(self) -> None:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node executable not installed")
        chk = subprocess.run(
            [node, "--check", str(APP_JS)],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(chk.returncode, 0, msg=f"node --check failed:\n{chk.stderr}\n{chk.stdout}")

        run = subprocess.run(
            [node, "--test", str(NODE_TEST_MJS)],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(run.returncode, 0, msg=f"node --test failed:\n{run.stdout}\n{run.stderr}")


class TestStaticParityPhase6B(unittest.TestCase):
    def setUp(self) -> None:
        self.html = INDEX_HTML.read_text(encoding="utf-8")
        self.css = APP_CSS.read_text(encoding="utf-8")
        self.js = APP_JS.read_text(encoding="utf-8")
        self.getting_started = GETTING_STARTED_MD.read_text(encoding="utf-8")
        self.parser = _DomParityParser()
        self.parser.feed(self.html)

    def test_html_ids_and_toast_placement(self) -> None:
        seen: set[str] = set()
        dupes: list[str] = []
        for el_id in self.parser.ids:
            if el_id in seen:
                dupes.append(el_id)
            seen.add(el_id)
        self.assertEqual(dupes, [], f"Duplicate HTML IDs: {dupes}")
        self.assertEqual(self.parser.toast_parent, "body")
        for req_id in (
            "btn-prompts-regenerate",
            "btn-wiz-register-mcp",
            "wiz-step4-mcp-summary",
            "btn-banner-clear-project-pause",
        ):
            self.assertIn(req_id, seen, f"Missing required ID #{req_id}")

    def test_no_help_tip_inside_label_and_no_inline_styles(self) -> None:
        self.assertEqual(self.parser.help_in_label, [])
        self.assertEqual(self.parser.inline_styles, [])
        self.assertIsNone(
            re.search(r"<label\b[^>]*>(?:(?!</label>).)*class=[\"'][^\"']*help-tip", self.js, re.S),
            "app.js renders a help-tip button inside <label>",
        )
        self.assertIsNone(
            re.search(r"\bstyle\s*=\s*['\"]", self.js),
            "app.js contains inline HTML style attribute",
        )

    def test_css_rules_and_braces(self) -> None:
        self.assertNotIn("::details-content", self.css)
        stripped = _strip_css_comments_and_strings(self.css)
        self.assertEqual(stripped.count("{"), stripped.count("}"), "Unbalanced braces in app.css")

        for sel in (".modal", ".toast", ".app-footer"):
            match = re.search(rf"{re.escape(sel)}\s*\{{([^}}]*)\}}", stripped)
            self.assertIsNotNone(match, f"Missing CSS block for {sel}")
            self.assertIn("var(--surface-solid)", match.group(1), f"{sel} must use var(--surface-solid)")

        reduced_block = _extract_media_block(stripped, r"@media\s*\(\s*prefers-reduced-motion\s*:\s*reduce\s*\)")
        self.assertIn(".prov-spin", reduced_block)

    def test_numeric_input_bounds_match_config(self) -> None:
        alias_map = {
            "wiz-workers": ("pools", "workers"),
            "wiz-submitters": ("submission", "submitters"),
        }
        checked = 0
        for attrs in self.parser.number_inputs:
            field = attrs.get("data-field", "")
            if field and "." in field:
                section, key = field.split(".", 1)
            elif attrs.get("id") in alias_map:
                section, key = alias_map[attrs["id"]]
            else:
                continue
            self.assertIn(section, CONFIG_FIELD_BOUNDS, f"Unknown section {section}")
            self.assertIn(key, CONFIG_FIELD_BOUNDS[section], f"Unknown bound {section}.{key}")
            spec = CONFIG_FIELD_BOUNDS[section][key]
            self.assertAlmostEqual(float(attrs["min"]), float(spec["min"]), msg=f"{section}.{key} min mismatch")
            self.assertAlmostEqual(float(attrs["max"]), float(spec["max"]), msg=f"{section}.{key} max mismatch")
            checked += 1
        self.assertGreaterEqual(checked, 15)

    def test_zero_slash_schedule_references(self) -> None:
        for label, text in (
            ("index.html", self.html),
            ("app.js", self.js),
            ("docs/GETTING_STARTED.md", self.getting_started),
        ):
            self.assertNotIn("/schedule", text, f"Unexpected /schedule reference in {label}")

        # Retired UI controls must stay absent; consolidated orphan-guard and remote-only markers must exist
        for removed in ("set-ov-north-star", "set-hyg-orphan-enforce", "max_attempt_minutes", "daily_budget_usd"):
            self.assertNotIn(removed, self.html, f"Retired control {removed!r} still in index.html")
            self.assertNotIn(removed, self.js, f"Retired control {removed!r} still in app.js")
        for required in (
            "set-hyg-orphan-enabled",
            "set-local-pace-field",
            "set-local-res-slots-field",
            "set-local-res-reserve-field",
            "set-local-elan-field",
            "set-remote-only-note",
        ):
            self.assertIn(f'id="{required}"', self.html, f"Missing required element #{required} in index.html")
        self.assertIn("const DEFAULT_UI_OPACITY = 40;", self.js)
        self.assertIn("uses_local_compute", self.js)


class TestBackendContractsPhase6B(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.ws = Path(self._tmp.name) / "ws"
        self.ws.mkdir(parents=True, exist_ok=True)
        self.cfg = _make_workspace_config(self.ws)
        env_patch = mock.patch.dict(
            os.environ,
            {k: v for k, v in os.environ.items() if k not in ("LTS_AGGRESSIVENESS", "OMA_GITHUB_HANDLE")},
            clear=True,
        )
        env_patch.start()
        self.addCleanup(env_patch.stop)

    def test_config_pool_bounds_backup_flag_and_systematize_floor(self) -> None:
        self.assertEqual(CONFIG_FIELD_BOUNDS["pools"]["workers"]["max"], MAX_WORKERS)
        self.assertNotIn("max_attempt_minutes", CONFIG_FIELD_BOUNDS["pools"])
        self.assertNotIn("daily_budget_usd", CONFIG_FIELD_BOUNDS["pools"])
        self.assertNotIn("rss_cap_mb", CONFIG_FIELD_BOUNDS["resources"])
        self.assertNotIn("verify_rss_cap_mb", CONFIG_FIELD_BOUNDS["resources"])
        self.assertNotIn("orphan_guard_enforce", CONFIG_FIELD_BOUNDS["hygiene"])
        self.assertNotIn("max_worker_rss_mb", CONFIG_FIELD_BOUNDS["hygiene"])
        self.assertNotIn("north_star_metric", CONFIG_FIELD_BOUNDS["overseer"])
        self.assertNotIn("ci_memory_ceiling_mb", CONFIG_FIELD_BOUNDS["overseer"])
        self.assertIn("orphan_guard_enabled", CONFIG_FIELD_BOUNDS["hygiene"])

        fresh_ws = Path(self._tmp.name) / "fresh"
        fresh_ws.mkdir(parents=True, exist_ok=True)
        fresh_cfg = FleetConfig(dict(self.cfg.data, workspace_dir=str(fresh_ws)), fresh_ws / "fleet.config.json")
        fresh_cfg.save()
        self.assertFalse(fresh_cfg.last_backup_written)
        fresh_cfg.save()
        self.assertTrue(fresh_cfg.last_backup_written)

        self.cfg.data.setdefault("overseer", {})["repeat_nudge_threshold"] = 1
        summary = systematize.summarize_ledger(self.cfg)
        self.assertEqual(
            summary.get("threshold", CONFIG_FIELD_BOUNDS["overseer"]["repeat_nudge_threshold"]["min"]),
            CONFIG_FIELD_BOUNDS["overseer"]["repeat_nudge_threshold"]["min"],
        )
        self.assertGreaterEqual(CONFIG_FIELD_BOUNDS["overseer"]["repeat_nudge_threshold"]["min"], 2)

    def test_service_settings_contract_and_save_flags(self) -> None:
        svc = FleetService(self.cfg.config_path)
        settings = svc.get_settings()
        self.assertEqual(settings["valid_pool_efforts"], list(VALID_POOL_EFFORTS))
        self.assertEqual(settings["validation_bounds"], CONFIG_FIELD_BOUNDS)

        _, errs = validate_settings_payload(
            {
                "pools": [
                    {"name": "BAD NAME", "harness": "codex", "workers": 40},
                    {"name": "beta", "harness": "codex", "workers": 25},
                ]
            },
            self.cfg.data,
        )
        self.assertIn("pools.0.name", errs)
        self.assertIn("pools", errs)

        no_daemons = {"running_count": 0, "running_total": 0, "daemons": []}
        no_ov = {"overseers": [], "running_overseers": 0, "stray_records": []}
        with (
            mock.patch.object(service_mod, "daemon_status", return_value=no_daemons),
            mock.patch.object(service_mod, "overseer_runtime_status", return_value=no_ov),
            mock.patch.object(service_mod, "pool_runtime_status", return_value={"pools": [], "running_workers": 0}),
            mock.patch.object(service_mod, "inspect_workspace_readiness", return_value={"oma_present": False, "missing_workers": [], "missing_submitters": [], "bwrap_incompatible_submitters": []}),
        ):
            res = svc.save_settings({"aggressiveness": "quiet"}, auto_regen_prompts=False)
        self.assertTrue(res["ok"])
        self.assertTrue(res["backup_written"])
        self.assertIn("warnings", res)
        self.assertIn("paused", res)
        self.assertIn("project_paused", res)
        self.assertIn("blocked_external", res)
        self.assertIn("removed_running_overseers", res)
        self.assertEqual(res["reload_impact"]["hot_reloaded"], [])
        self.assertIn("aggressiveness", res["reload_impact"]["will_apply_on_start"])

        # Removing a harness whose CLI overseer is currently running surfaces it in removed_running_overseers
        running_ov = {
            "overseers": [{"harness": "codex", "running": True, "mode": "cli_dispatch"}],
            "running_overseers": 1,
            "stray_records": [],
        }
        with (
            mock.patch.object(service_mod, "daemon_status", return_value=no_daemons),
            mock.patch.object(service_mod, "overseer_runtime_status", return_value=running_ov),
            mock.patch.object(service_mod, "pool_runtime_status", return_value={"pools": [], "running_workers": 0}),
            mock.patch.object(service_mod, "inspect_workspace_readiness", return_value={"oma_present": False, "missing_workers": [], "missing_submitters": [], "bwrap_incompatible_submitters": []}),
        ):
            res2 = svc.save_settings(
                {"pools": [{"name": "default", "harness": "antigravity", "workers": 2, "worker_names": ["a", "b"]}]},
                auto_regen_prompts=False,
            )
        self.assertEqual(res2["removed_running_overseers"], ["codex"])

    def test_service_overview_snapshot_bypass_live_flags_and_bounded_refresh(self) -> None:
        self.assertEqual(service_mod._PROFILE_WAIT_TIMEOUT_SEC, 0.75)
        svc = FleetService(self.cfg.config_path)
        self.cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
        self.cfg.paths.paused_flag.write_text("PAUSED\n", encoding="utf-8")

        import time as _time

        stale_ver_snap = {
            "ts_epoch": _time.time(),
            "window_minutes": 20,
            "config_version": "0" * 64,
            "backend": "local",
            "paused": True,
            "halt": {"paused": True, "project_paused": False, "blocked_external": False},
            "workers": [],
            "fleet_flags": ["NO_AUTO_FLAGS"],
            "cooldowns": {"cooling_worker_ids": [], "pools": {}},
        }
        svc.cfg_path_override = None
        snap_path = self.cfg.paths.claims_dir / "hygiene_snapshot.json"
        snap_path.write_text(json.dumps(stale_ver_snap), encoding="utf-8")

        fake_audit = {
            "window_minutes": 20,
            "backend": "local",
            "workers": [],
            "fleet_flags": ["PAUSED"],
            "submitter": {"handoff": {}, "batch": {}, "heartbeats": {}},
            "host": {"aggressiveness": "balanced", "ram_total_gb": 32, "ram_avail_gb": 24, "ram_used_gb": 8, "ram_used_pct": 25, "cpus": 8},
        }
        with (
            mock.patch.object(service_mod, "run_audit", return_value=fake_audit) as run_audit_mock,
            mock.patch.object(service_mod, "extended_daemon_status", return_value={"daemons": [], "running_count": 0}),
            mock.patch.object(service_mod, "overseer_runtime_status", return_value={"overseers": [], "running_overseers": 0}),
            mock.patch.object(service_mod, "pool_runtime_status", return_value={"pools": [], "running_workers": 0}),
            mock.patch.object(service_mod, "_workspace_is_initialized", return_value=True),
            mock.patch.object(svc, "_run_profile_refresh_singleflight", return_value={"profile": {"handle": "testuser", "status": "ok"}, "in_flight": False}) as refresh_mock,
        ):
            ov = svc.get_overview(refresh_profile=True)
        run_audit_mock.assert_called_once()
        self.assertIn("PAUSED", ov["audit"]["fleet_flags"])
        self.assertEqual(refresh_mock.call_args.kwargs.get("timeout_sec"), 0.75)

        # Matching config_version uses snapshot and recomputes live fleet_flags
        matching_snap = dict(stale_ver_snap, config_version=service_mod._config_version(self.cfg.config_path))
        snap_path.write_text(json.dumps(matching_snap), encoding="utf-8")
        with (
            mock.patch.object(service_mod, "run_audit", return_value=fake_audit) as run_audit_mock2,
            mock.patch.object(service_mod, "extended_daemon_status", return_value={"daemons": [], "running_count": 0}),
            mock.patch.object(service_mod, "overseer_runtime_status", return_value={"overseers": [], "running_overseers": 0}),
            mock.patch.object(service_mod, "pool_runtime_status", return_value={"pools": [], "running_workers": 0}),
            mock.patch.object(service_mod, "_workspace_is_initialized", return_value=True),
        ):
            ov2 = svc.get_overview(refresh_profile=False)
        run_audit_mock2.assert_not_called()
        self.assertIn("PAUSED", ov2["audit"]["fleet_flags"])

    def test_service_get_prompts_includes_workers_per_harness(self) -> None:
        svc = FleetService(self.cfg.config_path)
        prompts = svc.get_prompts(regenerate=False)
        self.assertTrue(prompts["overseer_by_harness"])
        entry = prompts["overseer_by_harness"][0]
        self.assertEqual(entry["harness"], "codex")
        self.assertEqual(entry["workers"], ["a", "b"])

    def test_service_start_provision_job_mcp_manual_required_and_snippet(self) -> None:
        svc = FleetService(self.cfg.config_path)
        ws_dir = Path(self._tmp.name) / "prov_ws"
        ws_dir.mkdir(parents=True, exist_ok=True)
        fake_snippet = {"mcpServers": {"lts": {"command": "lts-fleet"}}}

        def _fake_reg(_cfg, h_name, scope="workspace"):
            if h_name == "codex":
                return {"ok": True, "written": True, "config_path": str(ws_dir / ".codex.toml"), "message": "ok"}
            return {
                "ok": True,
                "written": False,
                "manual_paste": True,
                "snippet": fake_snippet,
                "message": "manual paste",
            }

        try:
            with (
                mock.patch.object(service_mod, "provision_workspace", return_value={"ok": True, "workspace_root": str(ws_dir), "warnings": []}),
                mock.patch.object(service_mod, "register_harness_mcp", side_effect=_fake_reg),
            ):
                started = svc.start_provision_job(
                    {
                        "workspace_dir": str(ws_dir),
                        "github_handle": "testuser",
                        "aggressiveness": "balanced",
                        "mode": "pr",
                        "workers": 2,
                        "submitters": 1,
                        "harness": "codex",
                        "register_harnesses": ["codex", "generic-mcp"],
                    }
                )
                t = svc._prov_thread
                if t is not None:
                    t.join(timeout=10.0)
        finally:
            t = svc._prov_thread
            if t is not None:
                t.join(timeout=10.0)
        self.assertTrue(started.get("id"))
        job = svc.get_provision_job()
        self.assertEqual(job["status"], "done")
        regs = job["result"]["mcp_registrations"]
        by_h = {r["harness"]: r for r in regs}
        self.assertTrue(by_h["codex"]["written"])
        self.assertFalse(by_h["codex"]["manual_required"])
        self.assertFalse(by_h["generic-mcp"]["written"])
        self.assertTrue(by_h["generic-mcp"]["manual_required"])
        self.assertEqual(by_h["generic-mcp"]["snippet"], fake_snippet)
        mcp_stage = next(s for s in job["stages"] if s["id"] == "mcp")
        self.assertIn("1/2 AI app(s) auto-connected", mcp_stage["detail"])

    def test_dispatch_overseer_stray_invalid_harness_and_self_pid_protection(self) -> None:
        daemons_dir = self.cfg.paths.daemons_dir
        daemons_dir.mkdir(parents=True, exist_ok=True)
        live_stray = daemons_dir / "overseer_claude-code.json"
        live_stray.write_text(json.dumps({"harness": "claude-code", "pid": 999991}), encoding="utf-8")
        dead_stray = daemons_dir / "overseer_gemini-cli.json"
        dead_stray.write_text(json.dumps({"harness": "gemini-cli", "pid": 999992}), encoding="utf-8")

        def _fake_liveness(meta):
            pid = meta.get("pid")
            return (pid == 999991, pid, "mock")

        with mock.patch.object(dispatch, "_inspect_record_liveness", side_effect=_fake_liveness):
            rt = dispatch.overseer_runtime_status(self.cfg)
        harnesses = {o["harness"]: o for o in rt["overseers"]}
        self.assertIn("claude-code", harnesses)
        self.assertTrue(harnesses["claude-code"].get("stray"))
        self.assertNotIn("gemini-cli", harnesses)

        with self.assertRaises(ValueError):
            dispatch.start_harness_overseer(self.cfg, "bogus")

        self_rec = daemons_dir / "overseer_codex.json"
        self_rec.write_text(json.dumps({"harness": "codex", "pid": os.getpid()}), encoding="utf-8")
        stop_res = dispatch.stop_harness_overseer(self.cfg, "codex")
        self.assertFalse(stop_res["ok"])
        self.assertTrue(self_rec.is_file(), "Protected self PID record must not be unlinked")
        self.assertEqual(stop_res["overseers"][0]["status"], "refused_unverified_identity")

    def test_tray_resume_and_project_resume_menu_spec(self) -> None:
        base_kwargs = dict(
            initialized=True,
            workspace_name="ws",
            workspace_root=str(self.ws),
            running_count=0,
            total_count=3,
            paused=True,
            halted=False,
            blocked_external=False,
            state="paused",
        )
        snap_normal = tray.TraySnapshot(project_paused=False, **base_kwargs)
        ids_normal = {item.get("id") for item in tray.build_tray_menu_spec(snap_normal)}
        self.assertIn(tray.IDM_RESUME, ids_normal)
        self.assertNotIn(tray.IDM_RESUME_PROJECT, ids_normal)

        snap_proj = tray.TraySnapshot(project_paused=True, **base_kwargs)
        ids_proj = {item.get("id") for item in tray.build_tray_menu_spec(snap_proj)}
        self.assertIn(tray.IDM_RESUME, ids_proj)
        self.assertIn(tray.IDM_RESUME_PROJECT, ids_proj)

        # Confirm command dispatch source passes exact project_wide booleans
        tray_src = Path(tray.__file__).read_text(encoding="utf-8")
        resume_block = tray_src.split("elif cmd == IDM_RESUME:", 1)[1].split("elif cmd == IDM_RESUME_PROJECT:", 1)[0]
        proj_block = tray_src.split("elif cmd == IDM_RESUME_PROJECT:", 1)[1].split("elif cmd == IDM_UNBLOCK_EXTERNAL:", 1)[0]
        self.assertIn("project_wide=False", resume_block)
        self.assertIn("project_wide=True", proj_block)

    def test_profile_sync_estimates_mcp_count_feed_priority_and_errors(self) -> None:
        def _fake_pts(_cfg, ids, allow_network=False, step_flags=None):
            return {
                pid: {"points": 10, "source": "catalog" if pid == "cat_prob" else "estimate", "is_step": False}
                for pid in ids
            }

        handoffs = [
            {"problem_id": "cat_prob", "stage": "queued", "is_step": False, "worker": "a"},
            {"problem_id": "fb_prob", "stage": "queued", "is_step": False, "worker": "b"},
        ]
        audit = {
            "halt": {"paused": False, "blocked_external": False},
            "submitter": {"handoff": {}, "batch": {}},
            "workers": [
                {"worker": "a", "pool": "mcp", "harness": "antigravity", "state": "WORKING", "active_claims": [{"problem": "p1"}]},
                {"worker": "b", "pool": "mcp", "harness": "antigravity", "state": "BLOCKED_EXTERNAL", "active_claims": [{"problem": "p2"}]},
            ],
        }
        pools = [
            {"name": "mcp", "harness": "antigravity", "mode": "mcp_attached", "configured_workers": 2, "running_count": 0},
        ]
        with (
            mock.patch.object(profile_sync, "collect_local_verified_proofs", return_value=handoffs),
            mock.patch.object(profile_sync, "resolve_points_for_problems", side_effect=_fake_pts),
        ):
            rt = profile_sync.compute_realtime_metrics(self.cfg, audit=audit, pools=pools, events=[])
        self.assertTrue(rt["pending_points_has_catalog_estimates"])
        self.assertTrue(rt["pending_points_has_fallback_estimates"])
        self.assertEqual(rt["active_mcp_solvers_count"], 1)
        self.assertEqual(rt["active_solvers_count"], 1)

        # PAUSED/BLOCKED_EXTERNAL takes precedence over claims/COMPILING, and empty prune_scratch skipped
        feeds = profile_sync.build_overview_feeds(
            self.cfg,
            audit={
                "halt": {"paused": True, "blocked_external": False},
                "workers": [
                    {"worker": "a", "pool": "mcp", "harness": "antigravity", "state": "COMPILING", "active_claims": [{"problem": "p1"}]},
                    {"worker": "b", "pool": "mcp", "harness": "antigravity", "state": "BLOCKED_EXTERNAL", "active_claims": [{"problem": "p2"}]},
                ],
            },
            pools=pools,
            realtime_metrics=rt,
            raw_events=[
                {"kind": "prune_scratch", "files": 0, "reclaimed_mb": 0, "worker": "a"},
                {"kind": "bus_advisory", "source_harness": "antigravity", "event_type": "WIN", "summary": "tip"},
            ],
        )
        solver_states = {s["worker"]: s["state"] for s in feeds["solvers"]}
        self.assertEqual(solver_states["a"], "paused")
        self.assertEqual(solver_states["b"], "blocked_external")
        ov_summaries = [e["summary"] for o in feeds["overseers"] for e in o.get("events", [])]
        self.assertTrue(any("Cross-harness advisory" in s for s in ov_summaries))
        self.assertFalse(any("0 old scratch file" in s for s in ov_summaries))

        sev, msg = profile_sync._format_feed_entry_summary({"kind": "submit_fail_no_transfer", "rc": 0, "problem": "p1"})
        self.assertEqual(sev, "err")
        self.assertIn("no transfer", msg)

    def test_hygiene_and_service_config_version_sha256_match(self) -> None:
        expected = hashlib.sha256(self.cfg.config_path.read_bytes()).hexdigest()
        self.assertEqual(len(expected), 64)
        self.assertEqual(hygiene._config_version_hash(self.cfg), expected)
        self.assertEqual(service_mod._config_version(self.cfg.config_path), expected)

    def test_step4b_external_blocker_parity_and_overseer_non_hot_reload_fields(self) -> None:
        base = self.cfg.data
        _, errs = service_mod.validate_settings_payload(
            {
                "overseer": {
                    "external_blocker": {
                        "probe_cmd": "echo 'unterminated",
                        "probe_interval_sec": 1,
                    }
                }
            },
            base,
        )
        self.assertIn("overseer.external_blocker.probe_cmd", errs)
        self.assertIn("overseer.external_blocker.probe_interval_sec", errs)

        _, errs_ctrl = service_mod.validate_settings_payload(
            {"overseer": {"external_blocker": {"probe_cmd": "echo hi\nwhoami"}}},
            base,
        )
        self.assertIn("overseer.external_blocker.probe_cmd", errs_ctrl)

        svc = service_mod.FleetService(self.cfg.config_path)
        fake_ov_rt = {
            "overseers": [
                {"harness": "codex", "mode": "cli_dispatch", "running": True},
                {"harness": "all", "mode": "cli_dispatch", "running": True},
            ]
        }
        with (
            mock.patch.object(
                service_mod,
                "daemon_status",
                return_value={"running_count": 1, "expected_count": 3, "daemons": [{"name": "hygiene", "running": True}]},
            ),
            mock.patch.object(service_mod, "overseer_runtime_status", return_value=fake_ov_rt),
        ):
            res = svc.save_settings({"overseer": {"review_interval_minutes": 5, "per_harness": False}})
        self.assertTrue(res["ok"], res)
        self.assertNotIn("overseer", res["reload_impact"]["hot_reloaded"])
        self.assertIn("overseer", res["reload_impact"]["will_apply_on_start"])
        self.assertIn("codex", res["removed_running_overseers"])
        self.assertTrue(res["reload_impact"].get("notes"))


if __name__ == "__main__":
    unittest.main()
