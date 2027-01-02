"""Offline behavioral tests for control-plane reliability, hygiene, dispatch, MCP, and CLI contracts."""
from __future__ import annotations

import contextlib
import http.client
import io
import json
import os
import socket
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

from lts_fleet.backend import CompileResult, VerifyResult
from lts_fleet.claims import (
    RC_SKIP_TRANSIENT,
    add_fleet_skip,
    block_external,
    claim_problem,
    get_active_cooldowns,
    set_worker_cooldown,
    unblock_external,
)
from lts_fleet.cli import main as cli_main
from lts_fleet.config import (
    DEFAULT_CONFIG,
    FleetConfig,
    validate_config_data,
)
from lts_fleet.events import (
    FEED_EVENT_KINDS,
    ack_inbox,
    append_jsonl_locked,
    log_event,
    post_inbox_message,
    publish_bus_event,
    read_bus_events,
    read_events,
    read_inbox,
    read_jsonl_rotated,
    utc_now_iso,
)
from lts_fleet.harnesses.dispatch import (
    _build_cli_command,
    build_overseer_launch_bundle,
    read_pool_paused_state,
    run_overseer_loop,
    start_harness_overseer,
    stop_harness_overseer,
)
from lts_fleet.hygiene import (
    _enumerate_processes_linux,
    _enumerate_processes_macos,
    _enumerate_processes_windows,
    _terminate_verified_pid,
    check_external_blocker_recovery,
    read_hygiene_snapshot,
    run_hygiene_loop,
    run_hygiene_tick,
    sweep_worker_orphans,
)
from lts_fleet.lean_ops import stage_target
from lts_fleet.mcp_server import (
    _MAX_MESSAGE_BYTES,
    FleetMcpDispatcher,
    FleetMcpHttpServer,
    _read_stdio_message_framed,
    _resolve_workspace_path,
    run_mcp_http,
    run_mcp_stdio,
)
from lts_fleet.overseer import (
    _has_unread_race_nudge,
    ack_step_back,
    compute_verified_solves_per_hour,
    prune_scratch,
    run_audit,
)
from lts_fleet.resources import HostSnapshot, process_start_id
from lts_fleet.submitter import run_submitter_daemon
from lts_fleet.systematize import (
    log_sys_fix,
    log_sys_harvest,
    log_sys_nudge,
    summarize_ledger,
)

_ENV_KEYS = (
    "OMA_GITHUB_HANDLE",
    "LTS_AGGRESSIVENESS",
    "LTS_FLEET_CONFIG",
    "LTS_FLEET_ALLOW_PLUGINS",
    "LTS_FLEET_TRUSTED_PLUGIN_ROOTS",
    "OMA_SUBMIT",
    "OMA_SUBMIT_KEY",
    "ELAN_HOME",
)


def _strict_json_loads(line: str) -> object:
    def _reject(token: str) -> None:
        raise ValueError(f"non-finite JSON constant: {token}")

    return json.loads(line, parse_constant=_reject)


def _make_stub_backend(name: str = "stub-backend"):
    stub = mock.Mock()
    stub.name = name
    stub.compile.return_value = CompileResult(0, 0.01, 0.0, "ok", [], name)
    stub.verify.return_value = VerifyResult(0, 0.01, 0.0, "ok", name)
    stub.resource_status.return_value = {"compile_slots_active": 0, "compile_slots_max": 2}
    return stub


class _Phase4BaseTestCase(unittest.TestCase):
    def setUp(self) -> None:
        clean_env = {k: v for k, v in os.environ.items() if k not in _ENV_KEYS}
        ep = mock.patch.dict(os.environ, clean_env, clear=True)
        ep.start()
        self.addCleanup(ep.stop)

        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.ws = Path(self._tmp.name).resolve()
        self.cfg_path = self.ws / "fleet.config.json"
        self.cfg = FleetConfig(
            {
                "schema_version": 2,
                "github_handle": "phasefouruser",
                "workspace_dir": str(self.ws),
                "pools": [
                    {
                        "name": "default",
                        "harness": "antigravity",
                        "model": "default",
                        "workers": 3,
                        "worker_names": ["a", "b", "c"],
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
            (self.cfg.paths.worker_oma(w) / "reductions").mkdir(parents=True, exist_ok=True)
            (self.cfg.paths.worker_oma(w) / "statements").mkdir(parents=True, exist_ok=True)
            self.cfg.paths.worker_fc(w).mkdir(parents=True, exist_ok=True)
            self.cfg.paths.worker_scratch(w).mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.submitter_oma("submitter") / "proofs").mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.submitter_oma("submitter") / ".oma" / "batch").mkdir(parents=True, exist_ok=True)
        self.cfg.paths.submitter_fc("submitter").mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.oma_root / "data").mkdir(parents=True, exist_ok=True)

    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli_main(["--config", str(self.cfg_path), *argv])
        return rc, out.getvalue(), err.getvalue()

    def _spawn_sleep_child(self, seconds: float = 30.0) -> subprocess.Popen[bytes]:
        proc = subprocess.Popen(
            [sys.executable, "-c", f"import time; time.sleep({seconds})"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        def _cleanup() -> None:
            if proc.poll() is None:
                try:
                    proc.terminate()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5.0)
            else:
                proc.wait(timeout=1.0)

        self.addCleanup(_cleanup)
        return proc


class EventsAndMaildirPhase4Tests(_Phase4BaseTestCase):
    def test_append_jsonl_locked_rotation_and_non_finite_floats(self) -> None:
        log_path = self.ws / "logs" / "sample.jsonl"
        for i in range(10):
            append_jsonl_locked(
                log_path,
                {"idx": i, "ts_epoch": 1000.0 + i, "pad": "x" * 60},
                max_bytes=220,
                backups=2,
            )
        arch1 = log_path.with_name(f"{log_path.name}.1")
        arch2 = log_path.with_name(f"{log_path.name}.2")
        self.assertTrue(log_path.is_file())
        self.assertTrue(arch1.is_file())
        self.assertTrue(arch2.is_file())
        self.assertLessEqual(log_path.stat().st_size, 220)

        parsed_rows = []
        for p in (arch2, arch1, log_path):
            for raw in p.read_text(encoding="utf-8").splitlines():
                self.assertTrue(raw.strip())
                parsed_rows.append(_strict_json_loads(raw))
        self.assertGreaterEqual(len(parsed_rows), 4)

        nan_path = self.ws / "logs" / "nonfinite.jsonl"
        append_jsonl_locked(
            nan_path,
            {
                "nan": float("nan"),
                "inf": float("inf"),
                "ninf": float("-inf"),
                "nested": [1.0, float("nan"), {"k": float("inf")}],
                "tup": (float("-inf"), 2.5),
            },
        )
        obj = _strict_json_loads(nan_path.read_text(encoding="utf-8").strip())
        self.assertIsNone(obj["nan"])
        self.assertIsNone(obj["inf"])
        self.assertIsNone(obj["ninf"])
        self.assertEqual(obj["nested"], [1.0, None, {"k": None}])
        self.assertEqual(obj["tup"], [None, 2.5])

        # log_event must sanitize non-finite floats without raising ValueError
        log_event(self.cfg, "a", "metric_probe", touch_hb=False, ratio=float("nan"), peak=float("inf"))
        ev_lines = [ln for ln in self.cfg.paths.events_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(ev_lines), 1)
        ev_obj = _strict_json_loads(ev_lines[0])
        self.assertIsNone(ev_obj["ratio"])
        self.assertIsNone(ev_obj["peak"])

    def test_read_jsonl_rotated_archives_out_of_order_and_non_dict(self) -> None:
        base_ts = time.time() - 120.0
        target = self.ws / "events.jsonl"
        arch1 = self.ws / "events.jsonl.1"
        arch2 = self.ws / "events.jsonl.2"

        arch2.write_text(
            "\n".join(
                [
                    json.dumps({"id": "arch2-old", "ts_epoch": base_ts - 500.0}),
                    json.dumps({"id": "arch2-in", "ts_epoch": base_ts + 1.0}),
                    "[]",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        arch1.write_text(
            "\n".join(
                [
                    json.dumps({"id": "arch1-in", "ts_epoch": base_ts + 2.0}),
                    "123",
                    '"plain-string"',
                    "{broken-json",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        # Include an out-of-order timestamp slightly below base_ts after newer rows
        target.write_text(
            "\n".join(
                [
                    json.dumps({"id": "cur-newer-1", "ts_epoch": base_ts + 10.0}),
                    json.dumps({"id": "cur-newer-2", "ts_epoch": base_ts + 12.0}),
                    json.dumps({"id": "cur-skew", "ts_epoch": base_ts - 10.0}),
                    "null",
                ]
            )
            + "\n",
            encoding="utf-8",
        )

        rows = read_jsonl_rotated(target, max_lines=50, since_epoch=base_ts)
        got_ids = [r["id"] for r in rows]
        self.assertEqual(got_ids, ["arch2-in", "arch1-in", "cur-newer-1", "cur-newer-2"])

        # read_events also traverses rotated events.jsonl.1 and skips non-dict JSON lines
        ev_arch = self.cfg.paths.events_file.with_name(f"{self.cfg.paths.events_file.name}.1")
        ev_arch.write_text(
            json.dumps({"kind": "archive_hit", "worker": "a", "ts_epoch": base_ts + 5.0}) + "\n[]\n",
            encoding="utf-8",
        )
        self.cfg.paths.events_file.write_text(
            json.dumps({"kind": "active_hit", "worker": "a", "ts_epoch": base_ts + 15.0}) + "\n[]\n",
            encoding="utf-8",
        )
        ev_rows = read_events(self.cfg, since_epoch=base_ts)
        self.assertEqual([r["kind"] for r in ev_rows], ["archive_hit", "active_hit"])

    def test_feed_event_kinds_includes_rescue_resolved(self) -> None:
        self.assertIn("rescue_resolved", FEED_EVENT_KINDS)

    def test_publish_bus_event_redaction_truncation_and_ms_precision(self) -> None:
        e1 = publish_bus_event(
            self.cfg,
            "codex",
            "advisory",
            summary="Use Authorization: Bearer supersecret-tok-1234 carefully",
            payload={
                "api_key": "raw-api-secret-xyz",
                "url": "https://alice:hunter2@example.invalid/hook",
                "note": "safe",
            },
        )
        e2 = publish_bus_event(
            self.cfg,
            "claude-code",
            "advisory",
            summary="Immediate follow-up event",
            payload={"blob": "z" * 20000},
        )
        raw_bus = self.cfg.paths.armada_bus_file.read_text(encoding="utf-8")
        self.assertNotIn("supersecret-tok-1234", raw_bus)
        self.assertNotIn("raw-api-secret-xyz", raw_bus)
        self.assertNotIn("hunter2", raw_bus)
        self.assertIn("[REDACTED]", raw_bus)

        # Sub-10ms microsecond-rounded ts_epoch preserves ordering for strict cursor polling
        self.assertIsInstance(e1["ts_epoch"], float)
        self.assertGreaterEqual(len(f"{e1['ts_epoch']:.6f}".split(".")[1]), 6)
        self.assertTrue(e2["payload"].get("_truncated"))
        bus_lines = [ln for ln in raw_bus.splitlines() if ln.strip()]
        for ln in bus_lines:
            self.assertLess(len(ln.encode("utf-8")), 16384)
            _strict_json_loads(ln)

        # Strict cursor polling immediately after e_a returns e_b even when published <10ms apart
        e_a = publish_bus_event(self.cfg, "codex", "cursor_test", summary="first")
        time.sleep(0.002)
        e_b = publish_bus_event(self.cfg, "codex", "cursor_test", summary="second")
        self.assertGreater(
            e_b["ts_epoch"],
            e_a["ts_epoch"],
            f"Expected strictly increasing microsecond ts_epoch: {e_a['ts_epoch']} vs {e_b['ts_epoch']}",
        )
        after_a = read_bus_events(self.cfg, since_epoch=e_a["ts_epoch"], event_types={"CURSOR_TEST"}, limit=10)
        self.assertEqual([r["summary"] for r in after_a], ["second"])

    def test_maildir_corrupt_message_quarantined_and_no_double_ack(self) -> None:
        delivered = post_inbox_message(self.cfg, "a", "Valid nudge", severity="warn")
        new_dir = self.cfg.paths.inbox_dir / "a" / "new"
        acked_dir = self.cfg.paths.inbox_dir / "a" / "acked"
        quarantine_dir = self.cfg.paths.inbox_dir / "a" / "quarantine"
        (new_dir / "bad_json.json").write_text("{truncated", encoding="utf-8")
        (new_dir / "non_dict.json").write_text("[]\n", encoding="utf-8")

        with contextlib.redirect_stderr(io.StringIO()):
            first_acked = ack_inbox(self.cfg, "a")
        self.assertEqual(first_acked, 1)
        self.assertFalse((new_dir / "bad_json.json").exists())
        self.assertFalse((new_dir / "non_dict.json").exists())
        q_files = sorted(p.name for p in quarantine_dir.glob("*.corrupt"))
        self.assertEqual(len(q_files), 2)
        self.assertTrue((acked_dir / f"{delivered['id']}.json").is_file())
        self.assertEqual(ack_inbox(self.cfg, "a"), 0)

        # Duplicate left in both new/ and acked/ after crash is deduplicated cleanly
        dup_path = new_dir / f"{delivered['id']}.json"
        dup_path.write_text((acked_dir / f"{delivered['id']}.json").read_text(encoding="utf-8"), encoding="utf-8")
        all_msgs = read_inbox(self.cfg, "a", unread_only=False)
        self.assertEqual(len([m for m in all_msgs if m.get("id") == delivered["id"]]), 1)
        self.assertEqual(read_inbox(self.cfg, "a", unread_only=True), [])

        # Legacy <w>.jsonl ack preserves unparseable lines verbatim
        legacy = self.cfg.paths.inbox_dir / "b.jsonl"
        legacy.write_text(
            "\n".join(
                [
                    "corrupt-legacy-line",
                    json.dumps({"id": "leg-1", "ts": utc_now_iso(), "message": "legacy", "acked": False}),
                    "[]",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        self.assertEqual(ack_inbox(self.cfg, "b"), 1)
        leg_lines = legacy.read_text(encoding="utf-8").splitlines()
        self.assertIn("corrupt-legacy-line", leg_lines)
        self.assertIn("[]", leg_lines)
        self.assertTrue(json.loads(leg_lines[1])["acked"])


class SystematizeAndConfigPhase4Tests(_Phase4BaseTestCase):
    def test_external_blocker_probe_interval_default_and_bounds(self) -> None:
        self.assertEqual(DEFAULT_CONFIG["overseer"]["external_blocker"]["probe_interval_sec"], 300.0)
        for valid in (10, 300.0, 86400):
            data = json.loads(json.dumps(self.cfg.data))
            data["overseer"]["external_blocker"] = {"probe_interval_sec": valid}
            errs, _ = validate_config_data(data)
            self.assertEqual(errs, [], f"Expected {valid!r} to be valid, got {errs}")

        for invalid in (9.9, 0, -10, 86401, True, "300", float("nan"), float("inf")):
            data = json.loads(json.dumps(self.cfg.data))
            data["overseer"]["external_blocker"] = {"probe_interval_sec": invalid}
            errs, _ = validate_config_data(data)
            self.assertTrue(
                any("probe_interval_sec" in e for e in errs),
                f"Expected probe_interval_sec error for {invalid!r}, got {errs}",
            )

    def test_log_sys_fix_and_harvest_reject_empty_files_and_normalize_kind(self) -> None:
        with self.assertRaises(ValueError):
            log_sys_fix(self.cfg, "cache_bug", 2, [], "")
        with self.assertRaises(ValueError):
            log_sys_fix(self.cfg, "cache_bug", 3, [], "ok")
        with self.assertRaises(ValueError):
            log_sys_harvest(self.cfg, "a", "pat", 2, [])
        with self.assertRaises(ValueError):
            log_sys_harvest(self.cfg, "a", "pat", 3, [], "ok")

        with self.assertRaises(ValueError) as ctx_fix:
            log_sys_fix(self.cfg, "gate_bug", 3, ["lts_fleet/claims.py"], "")
        self.assertIn("smoke_test", str(ctx_fix.exception))
        self.assertNotIn("--smoke-test", str(ctx_fix.exception))

        with self.assertRaises(ValueError) as ctx_harv:
            log_sys_harvest(self.cfg, "a", "fast_pat", 3, ["docs/LEAN4_PATTERNS.md"], "")
        self.assertIn("smoke_test", str(ctx_harv.exception))
        self.assertNotIn("--smoke-test", str(ctx_harv.exception))

        with self.assertRaises(ValueError):
            log_sys_fix(self.cfg, "cache_bug", 3, ["lts_fleet/claims.py"], "ok", kind="unknown_kind")

        fix_rec = log_sys_fix(
            self.cfg,
            "cache_bug",
            3,
            ["lts_fleet/claims.py"],
            "unit ok",
            kind="cache-fix",
            purged_poisoned_state=True,
        )
        self.assertEqual(fix_rec["kind"], "cache_fix")

    def test_summarize_ledger_incomplete_fix_retains_repeats_clears_and_recent_harvests(self) -> None:
        log_sys_nudge(self.cfg, "cache_bug", "a", "first")
        log_sys_nudge(self.cfg, "cache_bug", "b", "second")

        # Inject a legacy/incomplete poison-sensitive rung 3 fix without purge directly into ledger
        append_jsonl_locked(
            self.cfg.paths.systematization_ledger_file,
            {
                "ts": utc_now_iso(),
                "ts_epoch": round(time.time(), 2),
                "type": "fix",
                "rung": 3,
                "category": "cache_bug",
                "kind": "cache_fix",
                "files": ["lts_fleet/claims.py"],
                "smoke_test": "pytest ok",
                "purged_poisoned_state": False,
            },
        )
        s1 = summarize_ledger(self.cfg)
        self.assertIn("cache_bug", [r["category"] for r in s1["unsystematized_repeats"]])
        self.assertTrue(any(f.get("category") == "cache_bug" for f in s1["incomplete_fixes"]))

        # Complete purged fix supersedes incomplete entry and clears repeat count
        log_sys_fix(
            self.cfg,
            "cache_bug",
            3,
            ["lts_fleet/claims.py"],
            "unittest ok",
            kind="cache_fix",
            purged_poisoned_state=True,
            propagated=True,
        )
        s2 = summarize_ledger(self.cfg)
        self.assertNotIn("cache_bug", [r["category"] for r in s2["unsystematized_repeats"]])
        self.assertFalse(any(f.get("category") == "cache_bug" for f in s2["incomplete_fixes"]))

        # Incomplete harvest flagged and excluded from recent_harvests until complete harvest lands
        append_jsonl_locked(
            self.cfg.paths.systematization_ledger_file,
            {
                "ts": utc_now_iso(),
                "ts_epoch": round(time.time(), 2),
                "type": "harvest",
                "rung": 3,
                "source_worker": "a",
                "pattern": "fast_gcd",
                "files": [],
                "smoke_test": "ok",
            },
        )
        s3 = summarize_ledger(self.cfg)
        self.assertTrue(any(f.get("pattern") == "fast_gcd" for f in s3["incomplete_fixes"]))
        self.assertFalse(any(h.get("pattern") == "fast_gcd" for h in s3["recent_harvests"]))

        log_sys_harvest(
            self.cfg,
            "a",
            "fast_gcd",
            3,
            ["docs/LEAN4_PATTERNS.md"],
            "smoke ok",
            propagated=True,
        )
        s4 = summarize_ledger(self.cfg)
        self.assertFalse(any(f.get("pattern") == "fast_gcd" for f in s4["incomplete_fixes"]))
        self.assertTrue(any(h.get("pattern") == "fast_gcd" for h in s4["recent_harvests"]))


class DispatchQuotaAndCliPhase4Tests(_Phase4BaseTestCase):
    def _configure_codex_pools(self, *, on_quota_hit: str = "cooldown_and_shift", per_harness: bool = True) -> None:
        self.cfg.data["pools"] = [
            {
                "name": "p1",
                "harness": "codex",
                "model": "default",
                "effort": "high",
                "workers": 1,
                "worker_names": ["a"],
                "on_quota_hit": on_quota_hit,
            },
            {
                "name": "p2",
                "harness": "codex",
                "model": "gpt-test",
                "effort": "default",
                "workers": 1,
                "worker_names": ["b"],
                "on_quota_hit": on_quota_hit,
            },
        ]
        self.cfg.data["overseer"]["per_harness"] = per_harness
        self.cfg.save()
        self.cfg.paths.ready_prompts_dir.mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.ready_prompts_dir / "overseer.md").write_text("# Shared Overseer\n", encoding="utf-8")
        (self.cfg.paths.ready_prompts_dir / "overseer-codex.md").write_text("# Codex Overseer\n", encoding="utf-8")

    def test_build_overseer_launch_bundle_prompt_and_no_pool_mixing(self) -> None:
        self._configure_codex_pools(per_harness=True)
        with mock.patch("lts_fleet.harnesses.dispatch._resolve_cli_binary", return_value="/usr/bin/codex"):
            b = build_overseer_launch_bundle(self.cfg, "codex")
        self.assertTrue(str(b["prompt_file"]).endswith("overseer-codex.md"))
        self.assertIn("overseer-codex", b["bootstrap_instruction"])
        self.assertEqual(b.get("mcp_prompt_name"), "overseer-codex")
        # Must NOT mix model from p2 with effort from p1
        self.assertNotEqual((b["model"], b["effort"]), ("gpt-test", "high"))

    def test_build_cli_command_gemini_grok_and_scrubbed_env_live_loop(self) -> None:
        with mock.patch("lts_fleet.harnesses.dispatch._resolve_win_cmd_wrapper", side_effect=lambda b: [b]):
            g_cmd = _build_cli_command(
                self.cfg,
                harness="gemini-cli",
                model="gemini-test",
                effort="high",
                workdir=self.cfg.paths.root,
                bootstrap_instruction="audit",
                resolved_bin="/usr/bin/gemini",
            )
            self.assertEqual(g_cmd[0], "/usr/bin/gemini")
            self.assertIn("-p", g_cmd)
            self.assertIn("-m", g_cmd)
            self.assertIn("gemini-test", g_cmd)

            gr_cmd = _build_cli_command(
                self.cfg,
                harness="grok-build",
                model="grok-test",
                effort="high",
                workdir=self.cfg.paths.root,
                bootstrap_instruction="audit",
                resolved_bin="/usr/bin/grok",
            )
            self.assertEqual(gr_cmd[0], "/usr/bin/grok")
            self.assertIn("-p", gr_cmd)
            self.assertIn("--model", gr_cmd)
            self.assertIn("grok-test", gr_cmd)

        # Live stub CLI verifies scrubbed environment passed into run_overseer_loop child
        self._configure_codex_pools(per_harness=True)
        env_dump = self.ws / "child_env.json"
        stub_py = self.ws / "stub_overseer.py"
        stub_py.write_text(
            "import json, os, pathlib, sys\n"
            f"pathlib.Path({str(env_dump)!r}).write_text(json.dumps(dict(os.environ)), encoding='utf-8')\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        with mock.patch.dict(
            os.environ,
            {"LTS_AGGRESSIVENESS": "max", "OMA_GITHUB_HANDLE": "poison-override"},
        ), mock.patch(
            "lts_fleet.harnesses.dispatch._resolve_cli_binary",
            return_value=sys.executable,
        ), mock.patch(
            "lts_fleet.harnesses.dispatch._build_cli_command",
            return_value=[sys.executable, str(stub_py)],
        ):
            rc = run_overseer_loop(self.cfg, "codex", interval_sec=1, standby_interval_sec=1, max_cycles=1)
        self.assertEqual(rc, 0)
        child_env = json.loads(env_dump.read_text(encoding="utf-8"))
        self.assertNotIn("LTS_AGGRESSIVENESS", child_env)
        self.assertNotIn("OMA_GITHUB_HANDLE", child_env)
        self.assertEqual(child_env.get("PYTHONUTF8"), "1")
        self.assertEqual(child_env.get("PYTHONUNBUFFERED"), "1")
        self.assertEqual(child_env.get("LTS_ROLE"), "overseer")

    def test_run_overseer_loop_sleeps_silently_on_paused_flag(self) -> None:
        self._configure_codex_pools(per_harness=True)
        self.cfg.paths.paused_flag.write_text("paused for test\n", encoding="utf-8")
        marker = self.ws / "should_not_run.flag"
        stub_py = self.ws / "stub_paused.py"
        stub_py.write_text(
            f"import pathlib; pathlib.Path({str(marker)!r}).write_text('ran', encoding='utf-8')\n",
            encoding="utf-8",
        )
        driver = (
            "import sys; sys.path.insert(0, %r)\n"
            "from unittest import mock\n"
            "from lts_fleet.config import FleetConfig\n"
            "from lts_fleet.harnesses.dispatch import run_overseer_loop\n"
            "cfg = FleetConfig.load(explicit_path=%r)\n"
            "with mock.patch('lts_fleet.harnesses.dispatch._resolve_cli_binary', return_value=sys.executable), "
            "mock.patch('lts_fleet.harnesses.dispatch._build_cli_command', return_value=[sys.executable, %r]):\n"
            "    run_overseer_loop(cfg, 'codex', interval_sec=1, standby_interval_sec=1, max_cycles=1)\n"
        ) % (str(REPO_ROOT), str(self.cfg_path), str(stub_py))

        proc = subprocess.Popen(
            [sys.executable, "-c", driver],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            time.sleep(1.2)
            self.assertFalse(marker.exists(), "Overseer loop must sleep silently while PAUSED.flag is active")
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5.0)

        ov_log = self.cfg.paths.daemon_logs_dir / "overseer_codex.log"
        if ov_log.is_file():
            self.assertNotIn("overseer check-in @", ov_log.read_text(encoding="utf-8", errors="replace"))

    def test_on_quota_hit_policies_in_overseer_loop_and_config(self) -> None:
        for policy in ("cooldown_and_shift", "pause_pool"):
            data = json.loads(json.dumps(self.cfg.data))
            data["pools"][0]["on_quota_hit"] = policy
            errs, _ = validate_config_data(data)
            self.assertEqual(errs, [], policy)
        bad = json.loads(json.dumps(self.cfg.data))
        bad["pools"][0]["on_quota_hit"] = "ignore_forever"
        errs_bad, _ = validate_config_data(bad)
        self.assertTrue(any("on_quota_hit" in e for e in errs_bad))

        for policy in ("cooldown_and_shift", "pause_pool"):
            with self.subTest(policy=policy):
                sub_ws = self.ws / f"quota_{policy}"
                sub_ws.mkdir()
                cfg_p = sub_ws / "fleet.config.json"
                qcfg = FleetConfig(
                    {
                        "schema_version": 2,
                        "github_handle": "quotauser",
                        "workspace_dir": str(sub_ws),
                        "pools": [
                            {
                                "name": "qpool",
                                "harness": "codex",
                                "model": "default",
                                "workers": 1,
                                "worker_names": ["a"],
                                "on_quota_hit": policy,
                            }
                        ],
                    },
                    cfg_p,
                )
                qcfg.save()
                qcfg.paths.ensure_runtime_dirs()
                stub_py = sub_ws / "stub_quota.py"
                stub_py.write_text(
                    "import sys\n"
                    "print('Error: 429 rate limit quota exceeded', flush=True)\n"
                    "sys.exit(1)\n",
                    encoding="utf-8",
                )
                with mock.patch("lts_fleet.harnesses.dispatch._resolve_cli_binary", return_value=sys.executable), \
                     mock.patch("lts_fleet.harnesses.dispatch._build_cli_command", return_value=[sys.executable, str(stub_py)]):
                    run_overseer_loop(qcfg, "codex", interval_sec=1, standby_interval_sec=1, max_cycles=1)

                cds = get_active_cooldowns(qcfg)
                if policy == "cooldown_and_shift":
                    self.assertTrue(
                        bool(cds.get("pools")) or bool(cds.get("workers")),
                        f"Expected cooldown recorded under cooldown_and_shift, got {cds}",
                    )
                else:
                    self.assertTrue(
                        read_pool_paused_state(qcfg, "qpool") is not None
                        or bool(cds.get("pools"))
                        or qcfg.paths.paused_flag.is_file(),
                        f"Expected pool pause or cooldown under pause_pool, got {cds}",
                    )

    def test_stop_harness_overseer_rejects_non_numeric_and_protected_pid(self) -> None:
        d_dir = self.cfg.paths.daemons_dir
        bad_rec = d_dir / "overseer_codex.json"
        prot_rec = d_dir / "overseer_claude-code.json"
        dead_rec = d_dir / "overseer_gemini-cli.json"
        bad_rec.write_text(json.dumps({"harness": "codex", "pid": "not-a-pid"}), encoding="utf-8")
        prot_rec.write_text(json.dumps({"harness": "claude-code", "pid": os.getpid()}), encoding="utf-8")
        dead_rec.write_text(json.dumps({"harness": "gemini-cli", "pid": 99999999}), encoding="utf-8")

        with mock.patch("lts_fleet.harnesses.dispatch.pid_is_alive", return_value=False):
            res = stop_harness_overseer(self.cfg)
        self.assertFalse(res["ok"])
        by_h = {item["harness"]: item for item in res["overseers"]}
        self.assertIn("claude-code", by_h)
        self.assertFalse(by_h["claude-code"]["ok"])
        self.assertEqual(by_h["claude-code"]["status"], "refused_unverified_identity")
        self.assertTrue(prot_rec.is_file(), "protected_pid record must not be deleted")
        self.assertIn("gemini-cli", by_h)
        self.assertTrue(by_h["gemini-cli"]["ok"])
        self.assertFalse(dead_rec.exists())
        self.assertIn("codex", by_h)

    def test_cli_overseer_up_down_status_skip_transient_and_discover_all(self) -> None:
        self._configure_codex_pools(per_harness=True)
        with mock.patch("lts_fleet.harnesses.dispatch._resolve_cli_binary", return_value="/usr/bin/codex"):
            rc_st, out_st, _ = self._run_cli(["overseer", "status", "--json"])
            self.assertEqual(rc_st, 0)
            self.assertIn("overseers", json.loads(out_st))

            rc_up, out_up, _ = self._run_cli(["overseer", "up", "--harness", "codex", "--dry-run", "--json"])
            self.assertEqual(rc_up, 0)
            self.assertTrue(json.loads(out_up)["ok"])

            rc_dn, out_dn, _ = self._run_cli(["overseer", "down", "--harness", "codex", "--json"])
            self.assertEqual(rc_dn, 0)
            self.assertTrue(json.loads(out_dn)["ok"])

        # claim skip transient reason -> RC_SKIP_TRANSIENT (11), skip_targets.jsonl untouched
        rc_t1, out_t1, _ = self._run_cli(
            ["claim", "skip", "--problem", "mo-trans", "--reason", "HTTP 429 timeout", "--json"]
        )
        self.assertEqual(rc_t1, RC_SKIP_TRANSIENT)
        self.assertFalse(json.loads(out_t1)["added"])
        rc_t2, _, _ = self._run_cli(["claim", "skip", "--problem", "mo-trans", "--reason", "HTTP 429 timeout"])
        self.assertEqual(rc_t2, RC_SKIP_TRANSIENT)

        # Non-objective skip reason is routed to attempt_notes unless permanent=True
        self.assertFalse(add_fleet_skip(self.cfg, "mo-math", "a", "requires unsolved conjecture"))
        self.assertTrue(add_fleet_skip(self.cfg, "mo-math", "a", "requires unsolved conjecture", permanent=True))
        rc_dup, _, _ = self._run_cli(["claim", "skip", "--problem", "mo-math", "--reason", "requires unsolved conjecture"])
        self.assertEqual(rc_dup, 0)

        # discover next --mode all includes both direct root and tree targets
        now_i = int(time.time())
        self.cfg.paths.root_queue.write_text(
            json.dumps(
                {
                    "refreshed_epoch": now_i,
                    "items": [
                        {
                            "tier": "P1_known_root",
                            "priority": 1,
                            "id": "direct-root-1",
                            "kind": "known",
                            "depth": 0,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        self.cfg.paths.tree_queue.write_text(
            json.dumps(
                {
                    "refreshed_epoch": now_i,
                    "items": [
                        {
                            "tier": "P1_curated_catalog",
                            "priority": 1,
                            "rid": "tree-prob.R1",
                            "root": "tree-prob",
                            "kind": "known",
                            "depth": 1,
                            "total_h": 1,
                            "done_hs": [],
                            "open_hs": ["H1"],
                            "targets": ["tree-prob.R1.H1"],
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        rc_da, out_da, _ = self._run_cli(
            ["discover", "next", "--mode", "all", "--top", "10", "--no-live-check", "--unsharded", "--json"]
        )
        self.assertEqual(rc_da, 0)
        targets = {item["target"] for item in json.loads(out_da)}
        self.assertIn("direct-root-1", targets)
        self.assertIn("tree-prob.R1.H1", targets)


class HygieneAndOverseerPhase4Tests(_Phase4BaseTestCase):
    def test_hygiene_records_tick_errors_instead_of_swallowing(self) -> None:
        host = HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0)
        err_buf = io.StringIO()
        with mock.patch("lts_fleet.overseer.probe_host", return_value=host), \
             mock.patch("lts_fleet.overseer.check_live_race_status", return_value=({}, True, "")), \
             mock.patch("lts_fleet.hygiene._enumerate_processes", return_value=([], "")), \
             mock.patch("lts_fleet.hygiene.claims.prune_stale", side_effect=RuntimeError("boom-prune")), \
             contextlib.redirect_stderr(err_buf):
            snap = run_hygiene_tick(self.cfg, state={}, force_all=True)

        tick_errors = snap["hygiene"].get("tick_errors", {})
        self.assertTrue(tick_errors, f"Expected non-empty tick_errors, got {snap['hygiene']}")
        self.assertIn("boom-prune", json.dumps(tick_errors))
        self.assertIn("boom-prune", err_buf.getvalue())
        disk_snap = json.loads(self.cfg.paths.hygiene_snapshot_file.read_text(encoding="utf-8"))
        self.assertIn("boom-prune", json.dumps(disk_snap["hygiene"].get("tick_errors", {})))

    def test_hygiene_throttles_probe_cmd_and_unifies_recheck_event_name(self) -> None:
        counter_file = self.ws / "probe_count.txt"
        self.cfg.data["overseer"]["external_blocker"] = {
            "probe_cmd": [
                sys.executable,
                "-c",
                f"import pathlib, sys; p=pathlib.Path({str(counter_file)!r}); p.open('a').write('1\\n'); sys.exit(1)",
            ],
            "watch_files": [],
            "max_blocked_hours_before_recheck": 0.01,
            "probe_interval_sec": 300.0,
        }
        flag_p = block_external(self.cfg, "waiting for maintenance")
        old_t = time.time() - 120.0
        os.utime(flag_p, (old_t, old_t))
        # Legacy global env bypass no longer enables probe_cmd without path-scoped trust
        with mock.patch.dict(os.environ, {"LTS_FLEET_ALLOW_PLUGINS": "1"}), \
             contextlib.redirect_stderr(io.StringIO()):
            r_legacy = check_external_blocker_recovery(self.cfg, state={})
        self.assertTrue(r_legacy["active"])
        self.assertIsNone(r_legacy["probe_rc"])
        self.assertFalse(counter_file.exists())

        state: dict = {}
        with mock.patch.dict(os.environ, {"LTS_FLEET_TRUSTED_PLUGIN_ROOTS": str(self.ws.resolve())}):
            r1 = check_external_blocker_recovery(self.cfg, state=state)
            check_external_blocker_recovery(self.cfg, state=state)
            check_external_blocker_recovery(self.cfg, state=state)
        self.assertTrue(r1["active"])
        self.assertEqual(len(counter_file.read_text(encoding="utf-8").splitlines()), 1)
        self.assertIn("EXTERNAL_BLOCKER_RECHECK_DUE", r1["published"])
        unblock_external(self.cfg)

    def test_hygiene_redacts_cmdline_secrets_and_sweeps_verify_cache(self) -> None:
        host = HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0)
        in_ws = str(self.cfg.paths.workers_dir / "solver-a" / "tool.py")
        fake_procs = [
            {
                "pid": 60001,
                "ppid": 99999999,
                "rss_mb": 512.0,
                "cmdline": f"python {in_ws} --token super-secret-xyz Bearer bearer-secret-abc",
            }
        ]
        with mock.patch("lts_fleet.hygiene._enumerate_processes", return_value=(fake_procs, "")), \
             mock.patch("lts_fleet.hygiene.pid_is_alive", return_value=False):
            rep = sweep_worker_orphans(self.cfg, enforce=False)
        self.assertNotIn("super-secret-xyz", json.dumps(rep))
        self.assertNotIn("bearer-secret-abc", json.dumps(rep))

        # Seed expired & fresh verify_cache entries
        vc_dir = self.cfg.paths.claims_dir / "verify_cache"
        vc_dir.mkdir(parents=True, exist_ok=True)
        expired_f = vc_dir / "expired_key.json"
        fresh_f = vc_dir / "fresh_key.json"
        expired_f.write_text(json.dumps({"ts_epoch": time.time() - 40000.0, "blob": "old"}), encoding="utf-8")
        old_t = time.time() - 40000.0
        os.utime(expired_f, (old_t, old_t))
        fresh_f.write_text(json.dumps({"ts_epoch": time.time(), "blob": "new"}), encoding="utf-8")

        with mock.patch("lts_fleet.overseer.probe_host", return_value=host), \
             mock.patch("lts_fleet.overseer.check_live_race_status", return_value=({}, True, "")), \
             mock.patch("lts_fleet.hygiene._enumerate_processes", return_value=(fake_procs, "")), \
             mock.patch("lts_fleet.hygiene.pid_is_alive", return_value=False):
            snap = run_hygiene_tick(self.cfg, state={}, force_all=True)

        snap_txt = self.cfg.paths.hygiene_snapshot_file.read_text(encoding="utf-8")
        self.assertNotIn("super-secret-xyz", snap_txt)
        self.assertNotIn("bearer-secret-abc", snap_txt)
        self.assertFalse(expired_f.exists(), "Stale verify_cache entry must be swept")
        self.assertTrue(fresh_f.is_file(), "Fresh verify_cache entry must be kept")
        maint = snap["hygiene"]["maintenance"]
        self.assertTrue(maint["ran"])
        for key in ("scratch", "artifacts", "raced_cache_dropped", "stale_rescues_pruned"):
            self.assertIn(key, maint)

    def test_hygiene_os_enumerators_verified_terminator_and_loop(self) -> None:
        # 1. Linux /proc parser fixture (skips zombies)
        fake_proc = self.ws / "fake_proc"
        p_live = fake_proc / "1234"
        p_zombie = fake_proc / "1235"
        p_live.mkdir(parents=True)
        p_zombie.mkdir(parents=True)
        tail_fields = ["0"] * 22
        tail_fields[0] = "S"
        tail_fields[1] = "100"
        tail_fields[21] = "1024"
        (p_live / "stat").write_text("1234 (lean) " + " ".join(tail_fields), encoding="utf-8")
        (p_live / "cmdline").write_bytes(b"lean\x00worker.lean\x00")
        z_fields = list(tail_fields)
        z_fields[0] = "Z"
        (p_zombie / "stat").write_text("1235 (dead) " + " ".join(z_fields), encoding="utf-8")
        with mock.patch("lts_fleet.hygiene.Path", side_effect=lambda p: fake_proc if p == "/proc" else Path(p)):
            l_procs, l_err = _enumerate_processes_linux()
        self.assertEqual(l_err, "")
        self.assertEqual(len(l_procs), 1)
        self.assertEqual(l_procs[0]["pid"], 1234)
        self.assertEqual(l_procs[0]["cmdline"], "lean worker.lean")

        # 2. macOS ps parser fixture
        fake_ps = mock.Mock(
            returncode=0,
            stdout="  2345     1  4096 lean --check demo.lean\n  bad row\n",
            stderr="",
        )
        with mock.patch("lts_fleet.hygiene.subprocess.run", return_value=fake_ps):
            m_procs, m_err = _enumerate_processes_macos()
        self.assertEqual(m_err, "")
        self.assertEqual(len(m_procs), 1)
        self.assertEqual(m_procs[0]["pid"], 2345)
        self.assertAlmostEqual(m_procs[0]["rss_mb"], 4.0, places=2)

        # 3. Windows CIM JSON parser (both list and single-object dict)
        for payload in (
            [{"ProcessId": 3456, "ParentProcessId": 100, "WorkingSetSize": 2 * 1024 * 1024, "CommandLine": "lean.exe a.lean"}],
            {"ProcessId": 3457, "ParentProcessId": 100, "WorkingSetSize": 1024 * 1024, "CommandLine": "lean.exe b.lean"},
        ):
            fake_cim = mock.Mock(returncode=0, stdout=json.dumps(payload), stderr="")
            with mock.patch("lts_fleet.hygiene.subprocess.run", return_value=fake_cim):
                w_procs, w_err = _enumerate_processes_windows()
            self.assertEqual(w_err, "")
            self.assertEqual(len(w_procs), 1)
            self.assertIn("lean.exe", w_procs[0]["cmdline"])

        # 4. _terminate_verified_pid refuses mismatched start ID and kills matching dummy child
        child = self._spawn_sleep_child(30.0)
        start_tok = process_start_id(child.pid)
        self.assertTrue(bool(start_tok))
        self.assertFalse(_terminate_verified_pid(child.pid, expected_start="mismatch-start-id"))
        self.assertIsNone(child.poll())
        self.assertTrue(_terminate_verified_pid(child.pid, expected_start=start_tok))
        child.wait(timeout=5.0)
        self.assertIsNotNone(child.returncode)

        # 5. run_hygiene_loop singleton lock contention exits cleanly; once=True runs one tick
        with mock.patch("lts_fleet.hygiene._acquire_hygiene_singleton_lock", return_value=(None, "held")):
            self.assertEqual(run_hygiene_loop(self.cfg, once=True), 0)
        host = HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0)
        with mock.patch("lts_fleet.overseer.probe_host", return_value=host), \
             mock.patch("lts_fleet.overseer.check_live_race_status", return_value=({}, True, "")), \
             mock.patch("lts_fleet.hygiene._enumerate_processes", return_value=([], "")):
            self.assertEqual(run_hygiene_loop(self.cfg, once=True), 0)
        self.assertIsNotNone(read_hygiene_snapshot(self.cfg, max_age_sec=120.0))

    def test_prune_scratch_preserves_scratch_keep_and_staged_batches(self) -> None:
        sdir = self.cfg.paths.worker_scratch("a")
        keep_dir = sdir / "keep"
        staged_dir = self.cfg.paths.claims_dir / "staged_batches"
        keep_dir.mkdir(parents=True, exist_ok=True)
        staged_dir.mkdir(parents=True, exist_ok=True)

        disposable = sdir / "old_probe.lean"
        kept = keep_dir / "generator.lean"
        staged = staged_dir / "wave2.lean"
        for fp in (disposable, kept, staged):
            fp.write_text("-- aged\n", encoding="utf-8")
            old_t = time.time() - 48 * 3600
            os.utime(fp, (old_t, old_t))

        prune_scratch(self.cfg, older_than_hours=24.0)
        self.assertFalse(disposable.exists())
        self.assertTrue(kept.is_file(), "scratch/keep/ must survive prune_scratch")
        self.assertTrue(staged.is_file(), "claims/staged_batches/ must survive prune_scratch")

    def test_has_unread_race_nudge_exact_id_boundary(self) -> None:
        post_inbox_message(
            self.cfg,
            "a",
            "URGENT STOP (External Race): P.R1.H1 — @rival filed PR #12. Release claim immediately and pivot.",
            severity="urgent",
        )
        self.assertTrue(_has_unread_race_nudge(self.cfg, "a", "P.R1.H1"))
        self.assertFalse(_has_unread_race_nudge(self.cfg, "a", "P.R1"))
        self.assertFalse(_has_unread_race_nudge(self.cfg, "a", "P"))

    def test_compute_verified_solves_per_hour_excludes_submit_ok_and_reductions(self) -> None:
        log_event(self.cfg, "a", "submit_ok", touch_hb=False, problem="Q.R1.H1")
        log_event(self.cfg, "a", "atomic_submit_ok", touch_hb=False, items=["Q.R1", "Q.R1.H2"])
        vel0 = compute_verified_solves_per_hour(self.cfg)
        self.assertEqual(vel0["fleet"]["total_verified"], 0)

        now_iso = utc_now_iso()
        site_tsv = self.cfg.paths.submitter_oma("submitter") / ".oma" / "batch" / "site.tsv"
        site_tsv.write_text(
            f"{now_iso}\tsubmitter\treductions/Q.R1.lean\treceipt 10\n"
            f"{now_iso}\tsubmitter\tproofs/Q.R1.H1.lean\treceipt 11\n",
            encoding="utf-8",
        )
        vel1 = compute_verified_solves_per_hour(self.cfg)
        self.assertEqual(vel1["fleet"]["total_verified"], 1)

    def test_overseer_state_locked_update_and_win_harvest_suppression(self) -> None:
        host = HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0)
        now_iso = utc_now_iso()
        site_tsv = self.cfg.paths.submitter_oma("submitter") / ".oma" / "batch" / "site.tsv"
        rows = [f"{now_iso}\tsubmitter\tproofs/win-a{i}.lean\treceipt {200 + i}" for i in range(6)]
        rows.append(f"{now_iso}\tsubmitter\tproofs/win-b1.lean\treceipt 210")
        rows.append(f"{now_iso}\tsubmitter\tproofs/win-c1.lean\treceipt 211")
        site_tsv.write_text("\n".join(rows) + "\n", encoding="utf-8")
        res_file = self.cfg.paths.handoff_results
        res_rows = [json.dumps({"event": "submit_ok", "worker": "a", "problem": f"win-a{i}"}) for i in range(6)]
        res_rows.append(json.dumps({"event": "submit_ok", "worker": "b", "problem": "win-b1"}))
        res_rows.append(json.dumps({"event": "submit_ok", "worker": "c", "problem": "win-c1"}))
        res_file.write_text("\n".join(res_rows) + "\n", encoding="utf-8")

        r_before = run_audit(self.cfg, host=host, read_only=False)
        self.assertTrue(any(f.startswith("WIN_HARVEST_DUE") and "worker-a" in f for f in r_before["fleet_flags"]))

        # Deterministic concurrent ack_step_back during run_audit must survive write
        called = {"ack": False}
        orig_read_events = __import__("lts_fleet.overseer", fromlist=["read_events"]).read_events

        def _wrapped_read_events(*args, **kwargs):
            out = orig_read_events(*args, **kwargs)
            if not called["ack"]:
                called["ack"] = True
                ack_step_back(self.cfg)
            return out

        with mock.patch("lts_fleet.overseer.read_events", side_effect=_wrapped_read_events):
            r_mid = run_audit(self.cfg, host=host, read_only=False)
        self.assertEqual(r_mid["overseer_state"]["last_step_back_solves"], 8)

        # Recent harvest for worker-a suppresses WIN_HARVEST_DUE
        log_sys_harvest(
            self.cfg,
            "a",
            "fast_tactic",
            3,
            ["docs/LEAN4_PATTERNS.md"],
            "verified",
            propagated=True,
        )
        r_after = run_audit(self.cfg, host=host, read_only=True)
        self.assertFalse(any(f.startswith("WIN_HARVEST_DUE") and "worker-a" in f for f in r_after["fleet_flags"]))


class McpServerPhase4Tests(_Phase4BaseTestCase):
    def _call(self, disp: FleetMcpDispatcher, name: str, args: dict) -> tuple[bool, dict]:
        resp = disp.handle_request(
            {"jsonrpc": "2.0", "id": f"t-{name}", "method": "tools/call", "params": {"name": name, "arguments": args}}
        )
        res = resp["result"]
        return bool(res.get("isError")), json.loads(res["content"][0]["text"])

    def test_fleet_worker_cooldown_clear_refuses_empty_target(self) -> None:
        disp = FleetMcpDispatcher(self.cfg)
        set_worker_cooldown(self.cfg, worker="a", seconds=600, reason="quota")
        set_worker_cooldown(self.cfg, worker="b", seconds=600, reason="quota")

        is_err, _ = self._call(disp, "fleet_worker_cooldown", {"action": "clear"})
        self.assertTrue(is_err)
        self.assertEqual(set(get_active_cooldowns(self.cfg)["cooling_worker_ids"]), {"a", "b"})

        is_err_both, _ = self._call(disp, "fleet_worker_cooldown", {"action": "clear", "worker": "a", "pool": "default"})
        self.assertTrue(is_err_both)
        self.assertEqual(set(get_active_cooldowns(self.cfg)["cooling_worker_ids"]), {"a", "b"})

        is_err_all, out_all = self._call(disp, "fleet_worker_cooldown", {"action": "clear", "clear_all": True})
        self.assertFalse(is_err_all, out_all)
        self.assertEqual(get_active_cooldowns(self.cfg)["cooling_worker_ids"], [])

    def test_fleet_claim_omits_ttl_minutes(self) -> None:
        disp = FleetMcpDispatcher(self.cfg)
        tools_r = disp.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        claim_schema = next(t for t in tools_r["result"]["tools"] if t["name"] == "fleet_claim")
        self.assertNotIn("ttl_minutes", claim_schema["inputSchema"].get("properties", {}))

        is_err, out = self._call(disp, "fleet_claim", {"worker": "a", "problem_id": "no-ttl-p", "ignore_race": True})
        self.assertFalse(is_err, out)
        self.assertNotIn("ttl_minutes", out)

    def test_fleet_handoff_rejects_non_lean_and_oversized_without_clobber(self) -> None:
        disp = FleetMcpDispatcher(self.cfg)
        dst = self.cfg.paths.worker_oma("a") / "proofs" / "safe-p.lean"
        dst.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")

        bad_txt = self.cfg.paths.worker_scratch("a") / "notes.txt"
        bad_txt.write_text("not lean", encoding="utf-8")
        is_err1, _ = self._call(disp, "fleet_handoff", {"worker": "a", "problem_id": "safe-p", "proof_path": str(bad_txt)})
        self.assertTrue(is_err1)
        self.assertEqual(dst.read_text(encoding="utf-8"), "theorem OMA.solution : True := trivial\n")
        self.assertEqual(list(self.cfg.paths.handoff_pending.glob("*.json")), [])

        self.cfg.data["overseer"]["max_proof_bytes"] = 1024
        self.cfg.save()
        big_lean = self.cfg.paths.worker_scratch("a") / "huge.lean"
        big_lean.write_text("theorem OMA.solution : True := trivial -- " + ("x" * 1500) + "\n", encoding="utf-8")
        is_err2, _ = self._call(disp, "fleet_handoff", {"worker": "a", "problem_id": "safe-p", "proof_path": str(big_lean)})
        self.assertTrue(is_err2)
        self.assertEqual(dst.read_text(encoding="utf-8"), "theorem OMA.solution : True := trivial\n")
        self.assertEqual(list(self.cfg.paths.handoff_pending.glob("*.json")), [])

    def test_mcp_content_length_5000_digits_and_deep_json_recursion(self) -> None:
        # Stdio: 5000-digit Content-Length + 2000-level nested JSON followed by working ping
        cl_5000 = f"Content-Length: {'9' * 5000}\r\n\r\n{{}}"
        deep_json = ("[" * 2000) + ("]" * 2000)
        ping = json.dumps({"jsonrpc": "2.0", "id": 77, "method": "ping"})
        out_bio = io.BytesIO()
        rc = run_mcp_stdio(self.cfg, stdin=io.BytesIO((deep_json + "\n" + ping + "\n").encode("utf-8")), stdout=out_bio)
        self.assertEqual(rc, 0)
        lines = [json.loads(ln) for ln in out_bio.getvalue().decode("utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0]["error"]["code"], -32700)
        self.assertEqual(lines[1]["id"], 77)

        out_cl = io.BytesIO()
        rc_cl = run_mcp_stdio(self.cfg, stdin=io.BytesIO(cl_5000.encode("utf-8")), stdout=out_cl)
        self.assertEqual(rc_cl, 0)
        # Decode all Content-Length framed replies strictly
        raw_cl = out_cl.getvalue()
        self.assertTrue(raw_cl.startswith(b"Content-Length: "), raw_cl[:80])
        cl_lines: list[dict[str, Any]] = []
        pos = 0
        while pos < len(raw_cl):
            hdr_end = raw_cl.index(b"\r\n\r\n", pos)
            cl_len = int(raw_cl[pos:hdr_end].split(b":", 1)[1].strip())
            body_start = hdr_end + 4
            body_slice = raw_cl[body_start : body_start + cl_len]
            self.assertEqual(len(body_slice), cl_len)
            cl_lines.append(json.loads(body_slice.decode("utf-8")))
            pos = body_start + cl_len
        self.assertGreaterEqual(len(cl_lines), 1)
        self.assertIn("error", cl_lines[0])

        # HTTP: 5000-digit Content-Length returns 400 cleanly and server stays healthy
        srv = FleetMcpHttpServer(("127.0.0.1", 0), self.cfg, token="tok-http-42")
        th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        th.start()

        def _stop() -> None:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=3.0)

        self.addCleanup(_stop)
        raw_req = (
            f"POST /mcp HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{srv.bound_port}\r\n"
            f"X-LTS-Token: tok-http-42\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {'9' * 5000}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        with socket.create_connection(("127.0.0.1", srv.bound_port), timeout=5.0) as sock:
            sock.sendall(raw_req)
            resp_chunks = []
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                resp_chunks.append(chunk)
        status_line = b"".join(resp_chunks).split(b"\r\n", 1)[0]
        self.assertIn(b"400", status_line)

        conn = http.client.HTTPConnection("127.0.0.1", srv.bound_port, timeout=5.0)
        try:
            conn.request("GET", "/health")
            self.assertEqual(conn.getresponse().status, 200)
        finally:
            conn.close()

    def test_fleet_sys_fix_and_harvest_reject_empty_files(self) -> None:
        disp = FleetMcpDispatcher(self.cfg)
        is_err1, _ = self._call(
            disp, "fleet_sys_fix", {"category": "c", "rung": 3, "files": [], "smoke_test": "ok"}
        )
        self.assertTrue(is_err1)
        is_err2, _ = self._call(
            disp, "fleet_sys_harvest", {"source_worker": "a", "pattern": "p", "rung": 3, "files": [], "smoke_test": "ok"}
        )
        self.assertTrue(is_err2)

    def test_mcp_core_tools_symlink_bearer_framing_and_nudge_suppression(self) -> None:
        disp = FleetMcpDispatcher(self.cfg)
        # 1. Six core tool happy paths
        self.cfg.paths.tree_queue.write_text(
            json.dumps(
                {
                    "refreshed_epoch": int(time.time()),
                    "items": [
                        {
                            "tier": "P1_curated_catalog",
                            "priority": 1,
                            "rid": "mcp-core.R1",
                            "root": "mcp-core",
                            "kind": "known",
                            "depth": 1,
                            "total_h": 1,
                            "done_hs": [],
                            "open_hs": ["H1"],
                            "targets": ["mcp-core.R1.H1"],
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        is_err, nt = self._call(disp, "fleet_next_targets", {"worker": "a", "live_pending_check": False})
        self.assertFalse(is_err, nt)
        self.assertGreaterEqual(nt["count"], 1)

        stub = _make_stub_backend()
        proof_f = self.cfg.paths.worker_oma("a") / "proofs" / "mcp-core.lean"
        proof_f.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        with mock.patch("lts_fleet.lean_ops.load_backend", return_value=stub), \
             mock.patch("lts_fleet.lean_ops.download_file", return_value=False), \
             mock.patch("lts_fleet.lean_ops.http_get_text", return_value=(404, "")):
            is_err_st, st_out = self._call(
                disp, "fleet_stage", {"worker": "a", "problem_id": "mcp-core", "compile_oleans": False, "fetch_brief": False}
            )
            self.assertFalse(is_err_st, st_out)
            is_err_c, c_out = self._call(disp, "fleet_compile", {"worker": "a", "file_path": str(proof_f), "ignore_race": True})
            self.assertFalse(is_err_c, c_out)

        is_err_h, h_out = self._call(disp, "fleet_handoff", {"worker": "a", "problem_id": "mcp-core"})
        self.assertFalse(is_err_h, h_out)

        with mock.patch("lts_fleet.submitter.load_backend", return_value=stub):
            is_err_a, a_out = self._call(
                disp, "fleet_atomic_submit", {"worker": "a", "items": ["mcp-core"], "verify_only": True}
            )
            self.assertFalse(is_err_a, a_out)

        self.assertFalse(self._call(disp, "fleet_claim", {"worker": "a", "problem_id": "mcp-rel", "ignore_race": True})[0])
        is_err_rel, rel_out = self._call(disp, "fleet_release", {"worker": "a", "problem_id": "mcp-rel", "rescue": False})
        self.assertFalse(is_err_rel, rel_out)

        # 2. Symlink escape inside workspace rejected by _resolve_workspace_path
        outside = self.ws.parent / f"outside_{os.getpid()}.lean"
        outside.write_text("theorem t : True := trivial\n", encoding="utf-8")
        self.addCleanup(lambda: outside.unlink(missing_ok=True))
        link_p = self.ws / "escape_link.lean"
        try:
            link_p.symlink_to(outside)
        except (OSError, NotImplementedError):
            pass
        else:
            self.addCleanup(lambda: link_p.unlink(missing_ok=True))
            with self.assertRaises(ValueError):
                _resolve_workspace_path(self.cfg, str(link_p))

        # 3. Multibyte UTF-8 Content-Length framing over text stream
        text_body = "theorem t : ℝ := 0"
        body_bytes = text_body.encode("utf-8")
        framed = f"Content-Length: {len(body_bytes)}\r\n\r\n".encode("ascii") + body_bytes
        self.assertEqual(_read_stdio_message_framed(io.BytesIO(framed)), ("msg", text_body, "content-length"))

        # 4. fleet_overseer_post_advisory suppresses nudge_command_argv
        marker = self.ws / "hook_ran.txt"
        self.cfg.data["overseer"]["nudge_command_argv"] = [
            sys.executable,
            "-c",
            f"import pathlib; pathlib.Path({str(marker)!r}).write_text('x', encoding='utf-8')",
        ]
        self.cfg.save()
        disp_hook = FleetMcpDispatcher(self.cfg)
        with mock.patch.dict(os.environ, {"LTS_FLEET_TRUSTED_PLUGIN_ROOTS": str(self.ws.resolve())}):
            self.assertTrue(self.cfg.is_trusted_for_plugins())
            is_err_adv, _ = self._call(
                disp_hook, "fleet_overseer_post_advisory", {"worker": "a", "message": "check proof", "severity": "info"}
            )
        self.assertFalse(is_err_adv)
        self.assertFalse(marker.exists(), "MCP advisory must suppress nudge_command_argv")

        # 5. run_mcp_http + Authorization: Bearer + duplicate Content-Length + oversized body
        holder: dict[str, FleetMcpHttpServer] = {}
        ready = threading.Event()
        orig_cls = FleetMcpHttpServer

        def _capture_srv(addr, cfg, **kw):
            s = orig_cls(("127.0.0.1", 0), cfg, **kw)
            holder["srv"] = s
            ready.set()
            return s

        patcher = mock.patch("lts_fleet.mcp_server.FleetMcpHttpServer", side_effect=_capture_srv)
        patcher.start()
        self.addCleanup(patcher.stop)

        srv_thread = threading.Thread(
            target=run_mcp_http,
            kwargs={"cfg": self.cfg, "host": "127.0.0.1", "port": 0, "token": "bearer-tok-99"},
            daemon=True,
        )
        srv_thread.start()
        self.assertTrue(ready.wait(timeout=5.0))
        srv = holder["srv"]

        def _cleanup_http() -> None:
            srv.shutdown()
            srv_thread.join(timeout=3.0)

        self.addCleanup(_cleanup_http)
        rpc = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode("utf-8")

        conn = http.client.HTTPConnection("127.0.0.1", srv.bound_port, timeout=5.0)
        try:
            conn.request(
                "POST",
                "/mcp",
                body=rpc,
                headers={"Content-Type": "application/json", "Authorization": "Bearer bearer-tok-99"},
            )
            r_ok = conn.getresponse()
            self.assertEqual(r_ok.status, 200)
            self.assertEqual(json.loads(r_ok.read())["id"], 1)
        finally:
            conn.close()

        # Duplicate Content-Length -> 400
        dup_raw = (
            f"POST /mcp HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{srv.bound_port}\r\n"
            f"Authorization: Bearer bearer-tok-99\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(rpc)}\r\n"
            f"Content-Length: {len(rpc)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii") + rpc
        with socket.create_connection(("127.0.0.1", srv.bound_port), timeout=5.0) as sock:
            sock.sendall(dup_raw)
            dup_resp = sock.recv(4096)
        self.assertIn(b"400", dup_resp.split(b"\r\n", 1)[0])

        # Oversized Content-Length (> _MAX_MESSAGE_BYTES) -> 413
        big_raw = (
            f"POST /mcp HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{srv.bound_port}\r\n"
            f"Authorization: Bearer bearer-tok-99\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {_MAX_MESSAGE_BYTES + 10}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        with socket.create_connection(("127.0.0.1", srv.bound_port), timeout=5.0) as sock:
            sock.sendall(big_raw)
            big_resp = sock.recv(4096)
        self.assertIn(b"413", big_resp.split(b"\r\n", 1)[0])


class SubmitterAndLeanOpsPhase4Tests(_Phase4BaseTestCase):
    def test_run_submitter_daemon_once_returns_nonzero_on_send_failure(self) -> None:
        q_file = self.cfg.paths.submitter_oma("submitter") / ".oma" / "batch" / "queue.tsv"
        q_file.write_text("proofs/send_fail.lean\tabc123\n", encoding="utf-8")
        stub = _make_stub_backend()
        with mock.patch("lts_fleet.submitter.load_backend", return_value=stub), \
             mock.patch("lts_fleet.submitter.check_live_race_status", return_value=({}, True, "")), \
             mock.patch("lts_fleet.submitter._run_oma_send", return_value=(1, "boom")), \
             contextlib.redirect_stdout(io.StringIO()):
            rc = run_submitter_daemon(self.cfg, sub_name="submitter", once=True)
        self.assertNotEqual(rc, 0)

    def test_block_external_redacts_secrets_and_bounds_length(self) -> None:
        flag = block_external(self.cfg, "Bearer supersecret-9999 " + ("x" * 2000))
        content = flag.read_text(encoding="utf-8")
        self.assertNotIn("supersecret-9999", content)
        self.assertLessEqual(len(content.encode("utf-8")), 513)

    def test_stage_target_respects_pause_cooldown_skip_and_foreign_lock(self) -> None:
        stub = _make_stub_backend()
        with mock.patch("lts_fleet.lean_ops.load_backend", return_value=stub), \
             mock.patch("lts_fleet.lean_ops.download_file") as m_dl, \
             contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            # 1. Pause flag active
            self.cfg.paths.paused_flag.write_text("paused\n", encoding="utf-8")
            rc_pause = stage_target(self.cfg, "a", "p-paused", acquire_lease=True)
            self.assertNotEqual(rc_pause, 0)
            m_dl.assert_not_called()
            stub.compile.assert_not_called()
            self.cfg.paths.paused_flag.unlink()

            # 2. Worker cooldown active
            set_worker_cooldown(self.cfg, worker="a", seconds=600, reason="quota")
            rc_cd = stage_target(self.cfg, "a", "p-cd", acquire_lease=True)
            self.assertNotEqual(rc_cd, 0)
            m_dl.assert_not_called()
            for p in self.cfg.paths.cooldowns_dir.glob("*.json"):
                p.unlink()

            # 3. Fleet skip entry
            add_fleet_skip(self.cfg, "p-skip", "a", "requires unsolved conjecture")
            rc_skip = stage_target(self.cfg, "a", "p-skip", acquire_lease=True)
            self.assertNotEqual(rc_skip, 0)
            m_dl.assert_not_called()

            # 4. Foreign claim lock owned by worker b
            claim_problem(self.cfg, "b", "p-foreign", skip_remote_check=True)
            rc_for = stage_target(self.cfg, "a", "p-foreign", acquire_lease=True)
            self.assertNotEqual(rc_for, 0)
            m_dl.assert_not_called()


class Step4bControlPlaneRegressions(_Phase4BaseTestCase):
    def test_hygiene_refresh_no_self_deadlock_and_single_dot_state(self) -> None:
        from lts_fleet.mcp_server import _read_hygiene_snapshot_safe

        snap = _read_hygiene_snapshot_safe(self.cfg, refresh=True)
        self.assertFalse(snap.get("busy"), snap)
        self.assertFalse(snap.get("skipped"), snap)
        self.assertTrue((self.cfg.paths.claims_dir / ".hygiene_state.json").is_file())
        self.assertFalse((self.cfg.paths.claims_dir / "hygiene_state.json").exists())

    def test_done_index_shared_lock_and_atomic_multi_extraction(self) -> None:
        from lts_fleet.claims import append_done_index_ids
        from lts_fleet.overseer import _MAX_HANDOFF_META_RETENTION_HOURS, prune_merged_artifacts
        from lts_fleet.submitter import _record_done_index

        self.assertEqual(_MAX_HANDOFF_META_RETENTION_HOURS, 336.0)
        done_dir = self.cfg.paths.handoff_dir / "done"
        done_dir.mkdir(parents=True, exist_ok=True)
        old_ts = time.time() - (16 * 86400)

        f_single = done_dir / "1700000000_1_abcdef_solver-a_SingleDone.json"
        f_single.write_text(json.dumps({"bundle_type": "single", "problem": "SingleDone"}), encoding="utf-8")
        os.utime(f_single, (old_ts, old_ts))

        f_multi = done_dir / "1700000001_1_abcdef_solver-a_Root__atomic.json"
        f_multi.write_text(
            json.dumps(
                {
                    "bundle_type": "atomic_multi",
                    "items": [{"problem": "MultiA"}, {"problem": "MultiA.R1"}],
                }
            ),
            encoding="utf-8",
        )
        os.utime(f_multi, (old_ts, old_ts))

        _record_done_index(self.cfg, "SubIdx1")
        prune_merged_artifacts(self.cfg, older_than_hours=24.0, dry_run=False)
        self.assertFalse(f_single.exists())
        self.assertFalse(f_multi.exists())
        self.assertFalse((self.cfg.paths.claims_dir / "done_index.txt.lock").exists())
        idx_ids = set(self.cfg.paths.handoff_done_index.read_text(encoding="utf-8").splitlines())
        self.assertTrue({"SubIdx1", "SingleDone", "MultiA", "MultiA.R1"}.issubset(idx_ids), idx_ids)

        # Overseer refuses to unlink aged done when canonical append_done_index_ids fails
        f_keep = done_dir / "1700000002_1_abcdef_solver-a_KeepDone.json"
        f_keep.write_text(json.dumps({"bundle_type": "single", "problem": "KeepDone"}), encoding="utf-8")
        os.utime(f_keep, (old_ts, old_ts))
        with mock.patch("lts_fleet.overseer.append_done_index_ids", return_value=(False, 0)):
            prune_merged_artifacts(self.cfg, dry_run=False)
        self.assertTrue(f_keep.exists())

        ok, added = append_done_index_ids(self.cfg, ["KeepDone", "KeepDone"])
        self.assertTrue(ok)
        self.assertEqual(added, 1)

    def test_sigterm_handlers_in_mcp_http_and_cli_are_flag_only(self) -> None:
        import ast
        from pathlib import Path as _P

        root = _P(__file__).resolve().parent.parent
        for rel in ("lts_fleet/mcp_server.py", "lts_fleet/cli.py"):
            tree = ast.parse((root / rel).read_text(encoding="utf-8"), filename=rel)
            found = False
            for node in ast.walk(tree):
                if isinstance(node, ast.FunctionDef) and node.name == "_on_sigterm":
                    found = True
                    for sub in ast.walk(node):
                        if isinstance(sub, ast.Attribute) and sub.attr == "Thread":
                            self.fail(f"{rel}:_on_sigterm must not spawn Thread inside signal handler")
            self.assertTrue(found, f"{rel} missing _on_sigterm")

    def test_overseer_import_lean_raw_string_and_lock_timeout(self) -> None:
        from lts_fleet.overseer import ack_step_back, inspect_lean_artifact

        for snippet in ("import «Lean».Meta\ndef x := 1\n", "import\nLean\ndef x := 1\n"):
            p = self.cfg.paths.worker_scratch("a") / "chk_lean_imp.lean"
            p.write_text(snippet, encoding="utf-8")
            rep = inspect_lean_artifact(p, cfg=self.cfg, is_scratch=True)
            self.assertTrue(any("IMPORT_LEAN" in i or "LEAN" in i.upper() for i in rep["issues"]), rep)

        p_raw = self.cfg.paths.worker_scratch("a") / "chk_raw.lean"
        p_raw.write_text('def a := r#"foo " bar"#\naxiom bad : False\ndef b := ""\n', encoding="utf-8")
        rep_raw = inspect_lean_artifact(p_raw, cfg=self.cfg, is_scratch=True)
        self.assertTrue(any("AXIOM" in i.upper() for i in rep_raw["issues"]), rep_raw)

        @contextlib.contextmanager
        def _timed_out(*args, **kwargs):
            yield False

        with mock.patch("lts_fleet.overseer.file_lock", side_effect=_timed_out):
            ack_res = ack_step_back(self.cfg)
        self.assertFalse(ack_res["ok"])
        self.assertEqual(ack_res.get("error"), "lock_timeout")

    def test_dispatch_corrupt_pool_state_fails_closed_and_cli_allow_corrupt(self) -> None:
        from lts_fleet.harnesses.dispatch import read_pool_paused_state

        ps = self.cfg.paths.claims_dir / "pool_state.json"
        ps.write_text("{corrupt", encoding="utf-8")
        st = read_pool_paused_state(self.cfg, "default")
        self.assertIsNotNone(st)
        self.assertTrue(st.get("paused"))
        self.assertTrue(st.get("corrupt"))

        # Corrupt config still permits pool down & overseer down/stop
        self.cfg.config_path.write_text("{corrupt", encoding="utf-8")
        for bak in (self.cfg.config_path.with_suffix(".json.bak"),):
            bak.unlink(missing_ok=True)
        for argv in (["--config", str(self.cfg.config_path), "pool", "down"], ["--config", str(self.cfg.config_path), "overseer", "down"]):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc = cli_main(argv)
            self.assertEqual(rc, 0, argv)

    def test_submitter_verify_cache_scope_transitive_and_future_skew(self) -> None:
        from lts_fleet.submitter import (
            _load_verify_cache_entry,
            _relevant_earlier_hashes,
            _verify_cache_backend_scope,
        )

        self.cfg.data.setdefault("submission", {})["oma_sandbox"] = "off"
        s1 = _verify_cache_backend_scope(self.cfg, "local")
        self.cfg.data["submission"]["oma_sandbox"] = "on"
        s2 = _verify_cache_backend_scope(self.cfg, "local")
        self.assertNotEqual(s1, s2)
        self.cfg.data.setdefault("overseer", {})["max_proof_bytes"] = 262144
        s3 = _verify_cache_backend_scope(self.cfg, "local")
        self.assertNotEqual(s2, s3)

        # Transitive earlier reduction hash propagation (R_X -> P.R1 -> P.R1.H1) vs sibling leaf P.R1.H2
        rx_old = ("R_X", "reduction", "OMAReductions.R_X", "sha-rx-1", [])
        pr1 = ("P.R1", "reduction", "OMAReductions.P_R1", "sha-pr1", [("R_X", "sha-rx-1")])
        sib = ("P.R1.H2", "proof", "OMA.P_R1_H2", "sha-sib", [("P.R1", "sha-pr1")])
        h1_a = _relevant_earlier_hashes("P.R1.H1", b"import OMAReductions.P_R1\n", [rx_old, pr1, sib])
        rx_new = ("R_X", "reduction", "OMAReductions.R_X", "sha-rx-2", [])
        pr1_b = ("P.R1", "reduction", "OMAReductions.P_R1", "sha-pr1", [("R_X", "sha-rx-2")])
        h1_b = _relevant_earlier_hashes("P.R1.H1", b"import OMAReductions.P_R1\n", [rx_new, pr1_b, sib])
        self.assertNotEqual(h1_a, h1_b)
        sib_b = ("P.R1.H2", "proof", "OMA.P_R1_H2", "sha-sib-changed", [("P.R1", "sha-pr1")])
        h1_c = _relevant_earlier_hashes("P.R1.H1", b"import OMAReductions.P_R1\n", [rx_old, pr1, sib_b])
        self.assertEqual(h1_a, h1_c)

        # Future-skewed verify cache entry is treated as invalid miss
        vc_dir = self.cfg.paths.verify_cache_dir
        vc_dir.mkdir(parents=True, exist_ok=True)
        ck = "deadbeef" * 8
        (vc_dir / f"{ck}.json").write_text(
            json.dumps({"key": ck, "ts_epoch": time.time() + 600.0, "ok": True}),
            encoding="utf-8",
        )
        self.assertIsNone(_load_verify_cache_entry(self.cfg, ck))

    def test_mcp_inline_solver_role_and_post_404_close(self) -> None:
        disp = FleetMcpDispatcher(self.cfg, role="solver")
        p_in = self.cfg.paths.worker_scratch("a") / "inline_in.lean"
        p_in.write_text("theorem t : True := trivial\n", encoding="utf-8")
        resp = disp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "fleet_inline", "arguments": {"path": str(p_in)}},
            }
        )
        self.assertTrue(resp["result"].get("isError"), resp)

        srv = FleetMcpHttpServer(("127.0.0.1", 0), self.cfg, token="tok-404-close")
        th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        th.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", srv.bound_port, timeout=5)
            conn.request("POST", "/unknown", body=b'{"x":1}', headers={"Content-Type": "application/json"})
            r = conn.getresponse()
            r.read()
            self.assertEqual(r.status, 404)
            self.assertEqual((r.getheader("Connection") or "").lower(), "close")
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=3.0)

    def test_events_rotation_oserror_does_not_drop_event(self) -> None:
        ef = self.cfg.paths.events_file
        ef.parent.mkdir(parents=True, exist_ok=True)
        ef.write_text('{"ts_epoch":1,"kind":"seed","pad":"' + ("x" * 1024) + '"}\n', encoding="utf-8")
        with mock.patch("lts_fleet.events._rotate_jsonl_locked", side_effect=PermissionError("locked")), \
             mock.patch("lts_fleet.events._EVENTS_ROTATE_BYTES", 64):
            log_event(self.cfg, "fleet", "after_rot_err", touch_hb=False)
        rows = [json.loads(l) for l in ef.read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertTrue(any(r.get("kind") == "after_rot_err" for r in rows), rows)

    def test_mcp_solver_role_allowlist_and_argument_guards(self) -> None:
        self.cfg.data["armada"] = {"enabled": True, "node_id": "node-honest"}
        self.cfg.save()
        disp = FleetMcpDispatcher(self.cfg, role="solver")

        tools_resp = disp.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
        self.assertEqual(len(tool_names), 23, sorted(tool_names))

        # Overseer/admin/destructive tools must be absent from tools/list and denied on tools/call
        for denied in (
            "fleet_overseer_strategy_set",
            "fleet_overseer_audit",
            "fleet_overseer_nudge",
            "fleet_skip_add",
            "fleet_daemons_control",
            "fleet_armada_admin",
        ):
            self.assertNotIn(denied, tool_names)
            r_den = disp.handle_request(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": denied, "arguments": {}}}
            )
            denied_ok = bool(r_den.get("error")) or bool((r_den.get("result") or {}).get("isError"))
            self.assertTrue(denied_ok, f"{denied} should be denied: {r_den}")

        # force_skip=True and ignore_race=True rejected under role='solver'
        for tool_name, args in (
            ("fleet_claim", {"worker": "a", "problem_id": "p-guard-1", "force_skip": True}),
            ("fleet_claim", {"worker": "a", "problem_id": "p-guard-2", "ignore_race": True}),
            ("fleet_compile", {"worker": "a", "problem_id": "p-guard-3", "path": "x.lean", "ignore_race": True}),
        ):
            r_arg = disp.handle_request(
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": tool_name, "arguments": args}}
            )
            self.assertTrue(r_arg["result"].get("isError"), f"{tool_name} {args} should be denied: {r_arg}")
            self.assertIn("not permitted", json.dumps(r_arg))

        # Spoofed author_node_id rejected on fleet_findings_report when armada.node_id is configured
        r_spoof = disp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "fleet_findings_report",
                    "arguments": {
                        "root_id": "r-spoof",
                        "kind": "note",
                        "summary": "spoof attempt",
                        "author_node_id": "node-evil",
                    },
                },
            }
        )
        self.assertTrue(r_spoof["result"].get("isError"), r_spoof)
        self.assertIn("author_node_id", json.dumps(r_spoof))


if __name__ == "__main__":
    unittest.main(verbosity=2)
