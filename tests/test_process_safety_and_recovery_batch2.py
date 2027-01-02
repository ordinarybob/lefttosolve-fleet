"""Offline regression suite for process safety, persistence, recovery, and provisioning (`-W error` safe)."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import signal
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

from lts_fleet import claims, daemon_ctl, events, hygiene, resources, setup_init, tray
from lts_fleet.config import FleetConfig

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


def _drift_sha256(data: bytes) -> str:
    norm = data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    return hashlib.sha256(norm).hexdigest()


class _IsolatedBatch2TestCase(unittest.TestCase):
    """Base test case with isolated temp workspace, home directory, and clean environment."""

    def setUp(self) -> None:
        clean_env = {k: v for k, v in os.environ.items() if k not in _ISOLATED_ENV_KEYS}
        self._tmp = tempfile.TemporaryDirectory(prefix="lts_proc_safety_")
        self.addCleanup(self._tmp.cleanup)
        self.tmp_root = Path(self._tmp.name).resolve()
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
            self.cfg.paths.worker_fc(w).mkdir(parents=True, exist_ok=True)
            self.cfg.paths.worker_scratch(w).mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.submitter_oma("submitter") / "proofs").mkdir(parents=True, exist_ok=True)
        self.cfg.paths.fc_root.mkdir(parents=True, exist_ok=True)


# =============================================================================
# 1. events.py archive-first rotation & temp recovery
# =============================================================================


class EventsRotationAndRecoveryTests(_IsolatedBatch2TestCase):
    """Verify archive-first JSONL rotation and orphaned temp recovery semantics."""

    def test_multi_backup_rotation_shifts_oldest_first(self) -> None:
        ev_path = self.cfg.paths.events_file
        ev_path.write_text('{"seq":3,"src":"live"}\n', encoding="utf-8")
        ev_path.with_name("events.jsonl.1").write_text('{"seq":2,"src":"arch1"}\n', encoding="utf-8")
        ev_path.with_name("events.jsonl.2").write_text('{"seq":1,"src":"arch2"}\n', encoding="utf-8")
        ev_path.with_name("events.jsonl.3").write_text('{"seq":0,"src":"arch3"}\n', encoding="utf-8")

        events._rotate_jsonl_locked(ev_path, max_bytes=10, backups=3)

        self.assertFalse(ev_path.exists())
        self.assertEqual(ev_path.with_name("events.jsonl.1").read_text(encoding="utf-8"), '{"seq":3,"src":"live"}\n')
        self.assertEqual(ev_path.with_name("events.jsonl.2").read_text(encoding="utf-8"), '{"seq":2,"src":"arch1"}\n')
        self.assertEqual(ev_path.with_name("events.jsonl.3").read_text(encoding="utf-8"), '{"seq":1,"src":"arch2"}\n')

        # Appending again with live exceeding max_bytes shifts again and keeps new record in live file.
        ev_path.write_text('{"seq":4,"src":"live2"}\n', encoding="utf-8")
        events.append_jsonl_locked(ev_path, {"seq": 5, "src": "appended"}, max_bytes=10, backups=3)

        self.assertEqual(ev_path.with_name("events.jsonl.3").read_text(encoding="utf-8"), '{"seq":2,"src":"arch1"}\n')
        self.assertEqual(ev_path.with_name("events.jsonl.2").read_text(encoding="utf-8"), '{"seq":3,"src":"live"}\n')
        self.assertEqual(ev_path.with_name("events.jsonl.1").read_text(encoding="utf-8"), '{"seq":4,"src":"live2"}\n')
        self.assertEqual(json.loads(ev_path.read_text(encoding="utf-8").strip()), {"seq": 5, "src": "appended"})

    def test_rotation_error_during_archive_shift_leaves_live_file_intact_without_rot_tmp(self) -> None:
        ev_path = self.cfg.paths.events_file
        live_content = '{"seq":10,"msg":"keep-me-1"}\n{"seq":11,"msg":"keep-me-2"}\n'
        ev_path.write_text(live_content, encoding="utf-8")
        ev_path.with_name("events.jsonl.1").write_text('{"seq":9}\n', encoding="utf-8")
        ev_path.with_name("events.jsonl.2").write_text('{"seq":8}\n', encoding="utf-8")

        real_replace = events.replace_with_retry

        def _fail_on_second_shift(src: Path, dst: Path, *args: object, **kwargs: object) -> None:
            if Path(src).name == "events.jsonl.2" and Path(dst).name == "events.jsonl.3":
                raise PermissionError(13, "Win32 sharing violation on archive .2 shift")
            real_replace(src, dst, *args, **kwargs)  # type: ignore[arg-type]

        with mock.patch.object(events, "replace_with_retry", side_effect=_fail_on_second_shift):
            with self.assertRaises(PermissionError):
                events._rotate_jsonl_locked(ev_path, max_bytes=10, backups=3)

            # Live events.jsonl must remain untouched and zero .rot.tmp files may exist.
            self.assertEqual(ev_path.read_text(encoding="utf-8"), live_content)
            rot_temps = [p.name for p in ev_path.parent.iterdir() if p.name.endswith((".rot.tmp", ".old.tmp"))]
            self.assertEqual(rot_temps, [])

            # append_jsonl_locked absorbs the rotation PermissionError and appends without dropping lines.
            events.append_jsonl_locked(ev_path, {"seq": 12, "msg": "after-perm-err"}, max_bytes=10, backups=3)

        lines = [json.loads(ln) for ln in ev_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual([ln["seq"] for ln in lines], [10, 11, 12])
        rot_temps = [p.name for p in ev_path.parent.iterdir() if p.name.endswith((".rot.tmp", ".old.tmp"))]
        self.assertEqual(rot_temps, [])

    def test_recover_orphaned_jsonl_rotation_temps_dead_and_live_pids(self) -> None:
        cdir = self.cfg.paths.claims_dir
        dead_pid = 999991
        live_pid = 999992

        def _fake_pid_alive(pid: int, **_kwargs: object) -> bool:
            return pid == live_pid

        # Scenario A: live target missing -> dead-PID .rot.tmp restored directly; dead .old.tmp removed; live temps skipped.
        restore_rot = cdir / f".missing_stream.jsonl.{dead_pid}.aaa111.rot.tmp"
        restore_rot.write_text('{"id":"restored-1"}\n{"id":"restored-2"}\n', encoding="utf-8")

        dead_old = cdir / f".events.jsonl.{dead_pid}.bbb222.old.tmp"
        dead_old.write_text('{"id":"obsolete"}\n', encoding="utf-8")

        live_rot = cdir / f".events.jsonl.{live_pid}.ccc333.rot.tmp"
        live_rot.write_text('{"id":"in-flight"}\n', encoding="utf-8")
        live_old = cdir / f".events.jsonl.{live_pid}.ddd444.old.tmp"
        live_old.write_text('{"id":"in-flight-old"}\n', encoding="utf-8")

        # Scenario B: live events.jsonl (no trailing newline) AND events.jsonl.1 both exist -> dead .rot.tmp appended losslessly.
        ev_live = cdir / "events.jsonl"
        ev_live.write_text('{"id":"existing-live"}', encoding="utf-8")
        ev_arch1 = cdir / "events.jsonl.1"
        ev_arch1.write_text('{"id":"existing-arch1"}\n', encoding="utf-8")
        append_rot = cdir / f".events.jsonl.{dead_pid}.eee555.rot.tmp"
        append_rot.write_text('{"id":"recovered-a"}\n{"id":"recovered-b"}\n', encoding="utf-8")

        # Scenario C: live bus.jsonl exists but bus.jsonl.1 missing -> dead .rot.tmp promoted to .1.
        bus_live = cdir / "bus.jsonl"
        bus_live.write_text('{"id":"bus-live"}\n', encoding="utf-8")
        bus_rot = cdir / f".bus.jsonl.{dead_pid}.fff666.rot.tmp"
        bus_rot.write_text('{"id":"bus-archived"}\n', encoding="utf-8")

        with mock.patch.object(events, "pid_is_alive", side_effect=_fake_pid_alive):
            rep = events.recover_orphaned_jsonl_rotation_temps(cdir, dry_run=False)

        self.assertEqual(rep["warnings"], [])
        self.assertFalse(restore_rot.exists())
        self.assertEqual(
            (cdir / "missing_stream.jsonl").read_text(encoding="utf-8"),
            '{"id":"restored-1"}\n{"id":"restored-2"}\n',
        )

        self.assertFalse(dead_old.exists())
        self.assertTrue(any(dead_old.name in s for s in rep["removed_old"]))

        # Live-PID temp files must be untouched and reported as skipped.
        self.assertTrue(live_rot.exists())
        self.assertTrue(live_old.exists())
        self.assertTrue(any(live_rot.name in s for s in rep["skipped_live"]))
        self.assertTrue(any(live_old.name in s for s in rep["skipped_live"]))

        # Appended lines preserved cleanly alongside pre-existing live line.
        self.assertFalse(append_rot.exists())
        ev_lines = [json.loads(ln)["id"] for ln in ev_live.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(ev_lines, ["existing-live", "recovered-a", "recovered-b"])

        # Promoted archive preserves all lines.
        self.assertFalse(bus_rot.exists())
        self.assertEqual((cdir / "bus.jsonl.1").read_text(encoding="utf-8"), '{"id":"bus-archived"}\n')


# =============================================================================
# 2. setup_init.py recovery & provisioning safety
# =============================================================================


class SetupInitRecoveryAndProvisioningTests(_IsolatedBatch2TestCase):
    """Verify interrupted-workspace recovery, doc migration, init guards, and streamed subprocess teardown."""

    def test_recover_interrupted_workspace_permission_error_vs_corrupt_json_restore(self) -> None:
        bak_path = self.cfg_path.with_suffix(".json.bak")
        valid_current = dict(self.cfg.data, github_handle="currentuser")
        valid_backup = dict(self.cfg.data, github_handle="backupuser")
        self.cfg_path.write_text(json.dumps(valid_current, indent=2) + "\n", encoding="utf-8")
        bak_path.write_text(json.dumps(valid_backup, indent=2) + "\n", encoding="utf-8")

        orig_read_text = Path.read_text

        def _transient_perm_error(path_obj: Path, *args: object, **kwargs: object) -> str:
            if path_obj == self.cfg.config_path:
                raise PermissionError(13, "transient sharing lock on fleet.config.json")
            return orig_read_text(path_obj, *args, **kwargs)  # type: ignore[arg-type]

        with mock.patch.object(Path, "read_text", autospec=True, side_effect=_transient_perm_error):
            rep_perm = setup_init.recover_interrupted_workspace(
                self.cfg,
                repair_corrupt_config=True,
                dry_run=False,
            )

        self.assertFalse(rep_perm["ok"])
        self.assertEqual(rep_perm["fixed"], [])
        self.assertTrue(any("Transient read error" in err for err in rep_perm["errors"]))
        # Config must NOT be reverted to .bak and no .corrupt.* copy should be written.
        still_on_disk = json.loads(self.cfg_path.read_text(encoding="utf-8"))
        self.assertEqual(still_on_disk["github_handle"], "currentuser")
        self.assertEqual(list(self.ws.glob("fleet.config.json.corrupt.*")), [])

        # Genuine corrupt JSON + valid .bak -> atomically preserves .corrupt.<ts> and restores .bak.
        corrupt_payload = b'{"github_handle": "broken_truncated'
        self.cfg_path.write_bytes(corrupt_payload)

        rep_corrupt = setup_init.recover_interrupted_workspace(
            self.cfg,
            repair_corrupt_config=True,
            dry_run=False,
        )

        self.assertTrue(rep_corrupt["ok"])
        self.assertTrue(any("Restored corrupt fleet.config.json" in msg for msg in rep_corrupt["fixed"]))
        restored = json.loads(self.cfg_path.read_text(encoding="utf-8"))
        self.assertEqual(restored["github_handle"], "backupuser")
        corrupt_copies = list(self.ws.glob("fleet.config.json.corrupt.*"))
        self.assertEqual(len(corrupt_copies), 1)
        self.assertEqual(corrupt_copies[0].read_bytes(), corrupt_payload)

    def test_defer_bwrap_submitter_repair_moves_issue_to_advisory(self) -> None:
        shared_mathlib = self.cfg.paths.fc_root / ".lake" / "packages" / "mathlib"
        shared_mathlib.mkdir(parents=True, exist_ok=True)

        sub_fc = self.cfg.paths.workers_dir / "submitter" / "formal-conjectures"
        (sub_fc / ".git").mkdir(parents=True, exist_ok=True)
        # Missing .lake/packages under self-contained bwrap submitter triggers is_sc_bad.

        with mock.patch.object(setup_init, "_needs_self_contained_bwrap_checkout", return_value=True):
            rep_strict = setup_init.recover_interrupted_workspace(
                self.cfg,
                defer_bwrap_submitter_repair=False,
                dry_run=False,
            )
            rep_deferred = setup_init.recover_interrupted_workspace(
                self.cfg,
                defer_bwrap_submitter_repair=True,
                dry_run=False,
            )

        self.assertTrue(any("bwrap submitter submitter" in m for m in rep_strict["manual_review"]))
        self.assertFalse(any("bwrap submitter submitter" in m for m in rep_strict["advisory"]))

        self.assertFalse(any("bwrap submitter submitter" in m for m in rep_deferred["manual_review"]))
        self.assertTrue(any("Deferred self-contained bwrap submitter submitter" in m for m in rep_deferred["advisory"]))

    def test_materialize_workspace_assets_migrates_custom_sections_and_preserves_on_error(self) -> None:
        fake_bundle = self.tmp_root / "bundled_assets"
        (fake_bundle / "docs").mkdir(parents=True, exist_ok=True)
        bundled_sop = "# Fleet SOP\n\n## Base Rule\nOriginal bundled rule.\n"
        (fake_bundle / "docs" / "FLEET_SOP.md").write_text(bundled_sop, encoding="utf-8")

        pack_sop = "# Fleet SOP\n\n## Base Rule\nUpdated Cargo Pack rule.\n"
        pack_sop_path = self.ws / "pack" / "knowledge" / "FLEET_SOP.md"
        pack_sop_path.parent.mkdir(parents=True, exist_ok=True)
        pack_sop_path.write_text(pack_sop, encoding="utf-8")

        custom_sop = (
            "# Fleet SOP\n\n"
            "## Base Rule\n"
            "Original bundled rule.\n\n"
            "## Local Operator Guardrail\n"
            "Always preserve this workspace-specific SOP note.\n"
        )
        dst_sop = self.ws / "docs" / "FLEET_SOP.md"
        dst_sop.parent.mkdir(parents=True, exist_ok=True)
        dst_sop.write_text(custom_sop, encoding="utf-8")

        pack_state_path = self.ws / "pack" / "state.json"
        pack_state_path.write_text(
            json.dumps(
                {
                    "applied_docs": {
                        "docs/FLEET_SOP.md": {
                            "sha256": _drift_sha256(custom_sop.encode("utf-8")),
                            "status": "updated",
                        }
                    }
                }
            ),
            encoding="utf-8",
        )

        # Case 1: force_refresh=True migrates (heading, body) tuples to docs/LOCAL_SOP_NOTES.md without TypeError.
        errors_ok: list[str] = []
        with mock.patch.object(setup_init, "_resolve_bundled_asset_root", return_value=fake_bundle):
            setup_init._materialize_workspace_assets(self.cfg, force_refresh=True, errors_out=errors_ok)

        self.assertEqual(errors_ok, [])
        local_notes = self.ws / "docs" / "LOCAL_SOP_NOTES.md"
        self.assertTrue(local_notes.is_file())
        notes_txt = local_notes.read_text(encoding="utf-8")
        self.assertIn("## Local Operator Guardrail", notes_txt)
        self.assertIn("Always preserve this workspace-specific SOP note.", notes_txt)
        self.assertEqual(dst_sop.read_text(encoding="utf-8"), pack_sop)

        # Case 2: if migration raises, dst_file must be preserved untouched and error recorded.
        custom_sop_v2 = (
            "# Fleet SOP\n\n"
            "## Base Rule\n"
            "Original bundled rule.\n\n"
            "## Unmigrated Crucial Note\n"
            "Must survive failed migration.\n"
        )
        dst_sop.write_text(custom_sop_v2, encoding="utf-8")
        pack_state_path.write_text(
            json.dumps(
                {
                    "applied_docs": {
                        "docs/FLEET_SOP.md": {
                            "sha256": _drift_sha256(custom_sop_v2.encode("utf-8")),
                            "status": "updated",
                        }
                    }
                }
            ),
            encoding="utf-8",
        )

        errors_fail: list[str] = []
        with mock.patch.object(setup_init, "_resolve_bundled_asset_root", return_value=fake_bundle), mock.patch(
            "lts_fleet.cargo_pack._append_sections_to_local_addendum",
            side_effect=OSError("simulated migration write error"),
        ), contextlib.redirect_stderr(io.StringIO()):
            setup_init._materialize_workspace_assets(self.cfg, force_refresh=True, errors_out=errors_fail)

        self.assertTrue(any("simulated migration write error" in err for err in errors_fail))
        self.assertEqual(dst_sop.read_text(encoding="utf-8"), custom_sop_v2)

    def test_run_init_recovers_from_bak_and_refuses_silent_overwrite_when_unrecoverable(self) -> None:
        bak_path = self.cfg_path.with_suffix(".json.bak")
        bak_data = dict(self.cfg.data, github_handle="restoredhandle")
        bak_path.write_text(json.dumps(bak_data, indent=2) + "\n", encoding="utf-8")
        corrupt_raw = b"{not valid json"
        self.cfg_path.write_bytes(corrupt_raw)

        cfg_corrupt = FleetConfig.load(explicit_path=self.cfg_path, allow_corrupt=True)
        self.assertTrue(bool(cfg_corrupt.load_error))

        fake_prov_ok = {
            "ok": True,
            "returncode": 0,
            "warnings": [],
            "config_path": str(self.cfg_path),
            "prompts": None,
            "stages": [],
        }
        with mock.patch.object(setup_init, "provision_workspace", return_value=fake_prov_ok) as m_prov, contextlib.redirect_stdout(
            io.StringIO()
        ), contextlib.redirect_stderr(io.StringIO()):
            rc = setup_init.run_init(
                cfg_corrupt,
                non_interactive=True,
                skip_clone=True,
                skip_cache=True,
            )

        self.assertEqual(rc, 0)
        self.assertEqual(cfg_corrupt.github_handle, "restoredhandle")
        self.assertEqual(cfg_corrupt.load_error, "")
        m_prov.assert_called_once()
        corrupt_copies = list(self.ws.glob("fleet.config.json.corrupt.*"))
        self.assertEqual(len(corrupt_copies), 1)
        self.assertEqual(corrupt_copies[0].read_bytes(), corrupt_raw)

        # Unrecoverable corrupt config (no valid .bak): refuses silent overwrite without replace_corrupt_config=True.
        bak_path.unlink()
        for cp in corrupt_copies:
            cp.unlink()
        corrupt_raw2 = b"{still broken json"
        self.cfg_path.write_bytes(corrupt_raw2)

        cfg_unrec = FleetConfig.load(explicit_path=self.cfg_path, allow_corrupt=True)
        err_buf = io.StringIO()
        with mock.patch.object(setup_init, "provision_workspace", return_value=fake_prov_ok) as m_prov_refuse, contextlib.redirect_stdout(
            io.StringIO()
        ), contextlib.redirect_stderr(err_buf):
            rc_refuse = setup_init.run_init(
                cfg_unrec,
                handle="freshuser",
                non_interactive=True,
                skip_clone=True,
                skip_cache=True,
                replace_corrupt_config=False,
            )

        self.assertEqual(rc_refuse, 1)
        m_prov_refuse.assert_not_called()
        self.assertIn("Refusing to silently overwrite", err_buf.getvalue())
        self.assertEqual(self.cfg_path.read_bytes(), corrupt_raw2)

        # Explicit replace_corrupt_config=True preserves .corrupt.<ts> and proceeds.
        cfg_replace = FleetConfig.load(explicit_path=self.cfg_path, allow_corrupt=True)
        with mock.patch.object(setup_init, "provision_workspace", return_value=fake_prov_ok) as m_prov_ok, contextlib.redirect_stdout(
            io.StringIO()
        ), contextlib.redirect_stderr(io.StringIO()):
            rc_replace = setup_init.run_init(
                cfg_replace,
                handle="freshuser",
                non_interactive=True,
                skip_clone=True,
                skip_cache=True,
                replace_corrupt_config=True,
            )

        self.assertEqual(rc_replace, 0)
        m_prov_ok.assert_called_once()
        self.assertEqual(cfg_replace.github_handle, "freshuser")
        corrupt_copies2 = list(self.ws.glob("fleet.config.json.corrupt.*"))
        self.assertEqual(len(corrupt_copies2), 1)
        self.assertEqual(corrupt_copies2[0].read_bytes(), corrupt_raw2)

    def test_stage2_oma_in_place_repair_skips_on_tracked_proof_edits_or_running_submitter(self) -> None:
        oma_root = self.cfg.paths.oma_root
        (oma_root / ".git").mkdir(parents=True, exist_ok=True)
        (oma_root / "proofs").mkdir(parents=True, exist_ok=True)
        # Missing tools/oma.sh so Stage 2 considers open-math-agents partial (need_oma = True).

        fc_root = self.cfg.paths.fc_root
        (fc_root / ".git").mkdir(parents=True, exist_ok=True)

        def _run_stage2(*, submitter_running: bool, tracked_status_out: str) -> tuple[dict[str, object], mock.Mock, mock.Mock]:
            def _fake_git_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                if "status" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout=tracked_status_out, stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with mock.patch.object(setup_init, "_materialize_workspace_assets"), mock.patch.object(
                setup_init,
                "generate_ready_prompts",
                return_value={"solver_files": [], "harnesses": [], "out_dir": str(self.ws / "prompts" / "ready")},
            ), mock.patch.object(self.cfg, "active_harnesses", return_value=[]), mock.patch.object(
                self.cfg, "tool_bin", side_effect=lambda key, _names: "git" if key == "git_bin" else None
            ), mock.patch.object(
                setup_init,
                "recover_interrupted_workspace",
                return_value={"ok": True, "skipped": False, "manual_review": []},
            ), mock.patch.object(
                setup_init, "_fc_checkout_is_complete", return_value=True
            ), mock.patch.object(
                setup_init, "_has_live_batch_lock", return_value=False
            ), mock.patch.object(
                setup_init, "_git_dir_is_valid", return_value=True
            ), mock.patch.object(
                setup_init, "_git_rev_parse", return_value="0123456789abcdef0123456789abcdef01234567"
            ), mock.patch.object(
                setup_init, "_read_repo_remote_url", return_value=setup_init.OMA_UPSTREAM_URL
            ), mock.patch.object(
                setup_init,
                "daemon_status",
                return_value={"daemons": [{"name": "submitter", "running": submitter_running}]},
            ), mock.patch.object(
                setup_init, "_run", side_effect=_fake_git_run
            ), mock.patch.object(
                setup_init, "_configure_sparse_oma"
            ) as m_sparse, mock.patch.object(
                setup_init,
                "_check_oma_replace_guard",
                wraps=setup_init._check_oma_replace_guard,
            ) as m_guard:
                res = setup_init.provision_workspace(
                    self.cfg,
                    skip_clone=False,
                    skip_cache=True,
                    log_cb=lambda _msg: None,
                )
            return res, m_sparse, m_guard

        # Case A: Tracked edits under proofs/ -> skips in-place checkout and falls through to _check_oma_replace_guard.
        res_dirty, m_sparse_dirty, m_guard_dirty = _run_stage2(
            submitter_running=False,
            tracked_status_out=" M proofs/local_work.lean\n",
        )
        m_sparse_dirty.assert_not_called()
        m_guard_dirty.assert_called_once()
        self.assertFalse(res_dirty["ok"])
        self.assertTrue(any("local proofs" in str(m) for m in res_dirty.get("manual_review") or []))

        # Case B: Submitter running -> skips in-place checkout and falls through to _check_oma_replace_guard.
        res_sub, m_sparse_sub, m_guard_sub = _run_stage2(
            submitter_running=True,
            tracked_status_out="",
        )
        m_sparse_sub.assert_not_called()
        m_guard_sub.assert_called_once()
        self.assertFalse(res_sub["ok"])
        self.assertTrue(any("submitter daemon(s) currently running" in str(m) for m in res_sub.get("manual_review") or []))

    def test_run_maybe_streamed_closes_win_job_on_popen_error_and_passes_expected_start_id(self) -> None:
        fake_job = 0x55AA1122
        with mock.patch.object(setup_init.sys, "platform", "win32"), mock.patch.object(
            setup_init._resources_mod, "_create_win_kill_on_close_job", return_value=fake_job
        ), mock.patch.object(
            setup_init._resources_mod, "_close_win_handle"
        ) as m_close, mock.patch.object(
            setup_init.subprocess, "Popen", side_effect=FileNotFoundError("binary missing")
        ):
            with self.assertRaises(FileNotFoundError):
                setup_init._run_maybe_streamed(["missing_tool_xyz"])
        m_close.assert_called_once_with(fake_job)

        # Verify cancel/timeout passes expected_start_id to terminate_process_tree and closes job cleanly.
        unblock_ev = threading.Event()
        cancel_ev = threading.Event()
        expected_sid = "win-start-424242"

        class _BlockingLines:
            def __init__(self) -> None:
                self.closed = False

            def __iter__(self) -> "_BlockingLines":
                return self

            def __next__(self) -> str:
                unblock_ev.wait(timeout=2.0)
                raise StopIteration

            def close(self) -> None:
                self.closed = True

        class _FakeStreamProc:
            def __init__(self) -> None:
                self.pid = 424242
                self.returncode: int | None = None
                self.stdout = _BlockingLines()

            def poll(self) -> int | None:
                return self.returncode

            def kill(self) -> None:
                self.returncode = 1
                unblock_ev.set()

            def wait(self, timeout: float | None = None) -> int:
                unblock_ev.wait(timeout=timeout or 2.0)
                if self.returncode is None:
                    self.returncode = 1
                return self.returncode

        fake_proc = _FakeStreamProc()
        term_calls: list[tuple[int, str]] = []

        def _fake_term(pid: int, *, expected_start_id: str = "", **_kwargs: object) -> bool:
            term_calls.append((pid, expected_start_id))
            fake_proc.returncode = 1
            unblock_ev.set()
            return True

        def _trigger_cancel() -> None:
            time.sleep(0.03)
            cancel_ev.set()

        t_cancel = threading.Thread(target=_trigger_cancel, daemon=True)
        t_cancel.start()
        self.addCleanup(lambda: (unblock_ev.set(), t_cancel.join(timeout=2.0)))

        with mock.patch.object(setup_init.sys, "platform", "win32"), mock.patch.object(
            setup_init._resources_mod, "_create_win_kill_on_close_job", return_value=fake_job
        ), mock.patch.object(
            setup_init._resources_mod, "_assign_win_job", return_value=True
        ), mock.patch.object(
            setup_init._resources_mod, "_close_win_handle"
        ) as m_close2, mock.patch.object(
            setup_init.subprocess, "Popen", return_value=fake_proc
        ), mock.patch.object(
            setup_init, "process_start_id", return_value=expected_sid
        ), mock.patch.object(
            setup_init, "terminate_process_tree", side_effect=_fake_term
        ):
            with self.assertRaises(RuntimeError):
                setup_init._run_maybe_streamed(
                    ["dummy_cmd"],
                    cancel_event=cancel_ev,
                    log_cb=lambda _ln: None,
                )

        self.assertTrue(len(term_calls) >= 1)
        self.assertEqual(term_calls[0], (424242, expected_sid))
        m_close2.assert_called_once_with(fake_job)


# =============================================================================
# 3. resources.py process-tree, slot-gate & subprocess teardown
# =============================================================================


class ResourcesProcessTreeAndGateTests(_IsolatedBatch2TestCase):
    """Verify Windows boot drift, CompileSlotGate policies, POSIX/Win32 tree kills, and subprocess teardown."""

    def test_boot_id_or_win_start_matches_tolerates_win_drift_with_proc_start(self) -> None:
        rec_boot = "win-1700000000"
        cur_boot = "win-1700000900"  # 900s > 120s tolerance
        self.assertFalse(resources.boot_id_matches(rec_boot, cur_boot))

        with mock.patch.object(resources, "process_start_id", return_value="133500000000000000"):
            self.assertTrue(
                resources.boot_id_or_win_start_matches(rec_boot, cur_boot, 55555, "133500000000000000")
            )
            self.assertFalse(
                resources.boot_id_or_win_start_matches(rec_boot, cur_boot, 55555, "133500000000000099")
            )
            self.assertFalse(
                resources.boot_id_or_win_start_matches(rec_boot, cur_boot, 55555, "")
            )
            # Non-Windows boot pair must never use the Windows start-id fallback.
            self.assertFalse(
                resources.boot_id_or_win_start_matches("linux-boot-old", "linux-boot-new", 55555, "133500000000000000")
            )

        with mock.patch.object(resources, "process_start_id", return_value=""):
            self.assertFalse(
                resources.boot_id_or_win_start_matches(rec_boot, cur_boot, 55555, "133500000000000000")
            )

    def test_compile_slot_gate_unverifiable_locks_and_starvation_escape_pinning(self) -> None:
        tight_snap = resources.HostSnapshot(
            platform="win32",
            logical_cpus=8,
            total_ram_gb=32.0,
            avail_ram_gb=9.0,  # >= ram_needed (7.5) but < ram_needed + gb_per_slot (12.5)
            used_ram_gb=23.0,
            ram_used_pct=71.9,
        )
        budget = resources.ResourceBudget(
            aggressiveness="balanced",
            host=tight_snap,
            max_concurrent_compiles=2,
            lean_threads=1,
            lean_memory_mb=6144,
            ram_reserve_gb=4.0,
            admit_floor_gb=3.5,
            recommended_workers=2,
            recommended_submitters=1,
            nice_delta=5,
            win_priority=0,
            gb_per_slot=5.0,
        )
        gate = resources.CompileSlotGate(
            self.cfg,
            budget=budget,
            label="solver-a",
            probe_fn=lambda: tight_snap,
            priority="interactive",
        )
        gate.slots_dir.mkdir(parents=True, exist_ok=True)

        # Part A: fresh vs expired "unverifiable" locks.
        now = time.time()
        fresh_lock = gate.slots_dir / "slot_00.lock"
        expired_lock = gate.slots_dir / "slot_01.lock"
        fresh_lock.write_text(
            json.dumps(
                {
                    "pid": 88881,
                    "boot_id": resources.host_boot_id(),
                    "proc_start": "unverif-1",
                    "token": "tok-fresh",
                    "ts": now - 120.0,
                }
            ),
            encoding="utf-8",
        )
        expired_lock.write_text(
            json.dumps(
                {
                    "pid": 88882,
                    "boot_id": resources.host_boot_id(),
                    "proc_start": "unverif-2",
                    "token": "tok-expired",
                    "ts": now - 4000.0,
                }
            ),
            encoding="utf-8",
        )
        os.utime(fresh_lock, (now - 120.0, now - 120.0))
        os.utime(expired_lock, (now - 4000.0, now - 4000.0))

        with mock.patch.object(resources, "lock_owner_status", return_value="unverifiable"), mock.patch.object(
            resources, "_batch_proc_status", return_value=None
        ):
            self.assertFalse(gate._is_lock_file_stale(fresh_lock, 3600.0))
            self.assertTrue(gate._is_lock_file_stale(expired_lock, 3600.0))
            alive = gate._reap_dead_slots(slot_max_age_sec=3600.0)

        self.assertEqual([p.name for p, _ in alive], ["slot_00.lock"])
        self.assertTrue(fresh_lock.exists())
        self.assertFalse(expired_lock.exists())
        fresh_lock.unlink()

        # Part B: 180s interactive starvation escape at active_count == 0 for max_slots=2 pinned to slot_00.lock.
        shipping_ticket = gate.slots_dir / "wait_1000_90001_ship01.ticket"
        shipping_meta = {
            "pid": os.getpid(),
            "boot_id": resources.host_boot_id(),
            "proc_start": resources.process_start_id(os.getpid()),
            "token": "ship-tok",
            "priority": "shipping",
            "ts": now - 5.0,
            "mono_ts": 1000.0,
            "stale_sec": 120.0,
            "max_age_sec": 960.0,
            "max_slots": 2,
            "ram_needed": 7.5,
        }
        shipping_ticket.write_text(json.dumps(shipping_meta) + "\n", encoding="utf-8")

        my_ticket = gate.slots_dir / "wait_2000_90002_intr01.ticket"
        my_meta = dict(shipping_meta, token="intr-tok", priority="interactive")
        gate._ticket_path = my_ticket

        self.assertEqual(
            gate._interactive_slot_cap(
                [],
                [(shipping_ticket, shipping_meta)],
                active_count=0,
                eff_avail=9.0,
                commit_ok=True,
                wait_sec=179.0,
            ),
            0,
        )
        self.assertFalse(
            gate._is_my_turn(
                [(shipping_ticket, shipping_meta), (my_ticket, my_meta)],
                0,
                9.0,
                commit_ok=True,
                wait_sec=179.0,
            )
        )
        self.assertEqual(
            gate._interactive_slot_cap(
                [],
                [(shipping_ticket, shipping_meta)],
                active_count=0,
                eff_avail=9.0,
                commit_ok=True,
                wait_sec=180.0,
            ),
            1,
        )
        self.assertTrue(
            gate._is_my_turn(
                [(shipping_ticket, shipping_meta), (my_ticket, my_meta)],
                0,
                9.0,
                commit_ok=True,
                wait_sec=180.0,
            )
        )
        gate._ticket_path = None

        # Exercise acquire() directly with a fast-forwarded monotonic clock past 180s and confirm pinning to slot_00.lock.
        mono_calls = [0]

        def _fast_mono() -> float:
            mono_calls[0] += 1
            # First two calls capture t0 & ticket_mono; subsequent calls are >= 185s elapsed.
            return 1000.0 if mono_calls[0] <= 2 else 1185.0

        attempted_indices: list[int] = []
        orig_try_slot = gate._try_acquire_slot

        def _spy_try_slot(idx: int, slot_max_age_sec: float | None = None) -> Path | None:
            attempted_indices.append(idx)
            return orig_try_slot(idx, slot_max_age_sec=slot_max_age_sec)

        with mock.patch.object(resources.time, "monotonic", side_effect=_fast_mono), mock.patch.object(
            gate, "_try_acquire_slot", side_effect=_spy_try_slot
        ):
            gate.acquire(timeout_sec=300.0, poll_sec=0.05, quiet=True)
            try:
                self.assertIsNotNone(gate._slot_path)
                assert gate._slot_path is not None
                self.assertEqual(gate._slot_path.name, "slot_00.lock")
                self.assertEqual(attempted_indices, [0])
            finally:
                gate.release()

        # Even if slot_00.lock acquisition races and returns None, starvation escape must NEVER spill to slot_01.lock.
        shipping_meta_race = dict(shipping_meta, ts=time.time(), mono_ts=2000.0)
        shipping_ticket.write_text(json.dumps(shipping_meta_race) + "\n", encoding="utf-8")
        attempted_race: list[int] = []
        mono_race = [0]

        def _fast_mono_race() -> float:
            mono_race[0] += 1
            if mono_race[0] <= 2:
                return 2000.0
            if mono_race[0] <= 6:
                return 2185.0
            return 2400.0  # Exceed timeout_sec=300.0 immediately after first slot attempt

        def _reject_slot(idx: int, slot_max_age_sec: float | None = None) -> Path | None:
            attempted_race.append(idx)
            return None

        with mock.patch.object(resources.time, "monotonic", side_effect=_fast_mono_race), mock.patch.object(
            gate, "_try_acquire_slot", side_effect=_reject_slot
        ):
            with self.assertRaises(TimeoutError):
                gate.acquire(timeout_sec=300.0, poll_sec=0.05, quiet=True)

        self.assertEqual(attempted_race, [0])

    def test_windows_terminate_process_tree_merges_fallback_and_kills_bottom_up(self) -> None:
        starts = {
            70001: "s-root",
            70002: "s-fb-only",
            70003: "s-shared-child",
            70004: "s-grandchild",
        }
        killed: list[tuple[int, str]] = []

        def _fake_win_term(pid: int, *, expected_start_id: str = "") -> bool:
            killed.append((pid, expected_start_id))
            return True

        with mock.patch.object(resources.sys, "platform", "win32"), mock.patch.object(
            resources, "_win_descendant_pids", return_value=[70001, 70003, 70004]
        ), mock.patch.object(
            resources, "process_start_id", side_effect=lambda p: starts.get(p, "")
        ), mock.patch.object(
            resources, "_win_terminate_process", side_effect=_fake_win_term
        ):
            ok = resources.terminate_process_tree(
                70001,
                expected_start_id="s-root",
                fallback_pids=[(70002, "s-fb-only"), (70003, "s-shared-child")],
            )

        self.assertTrue(ok)
        # Descendants killed bottom-up (deduplicated), root killed last.
        self.assertEqual(
            killed,
            [
                (70004, "s-grandchild"),
                (70003, "s-shared-child"),
                (70002, "s-fb-only"),
                (70001, "s-root"),
            ],
        )

    def test_posix_terminate_process_tree_pgid_isolation_empty_start_and_reuse_exit(self) -> None:
        # Process table: caller pid=500 shares PGID 600 with target root=600, unrelated sibling=501,
        # genuine child=601, grandchild=602, and empty-start child=603.
        fake_table = {
            500: (1, 600, 10),
            501: (500, 600, 10),  # Unrelated sibling sharing caller's PGID
            600: (500, 600, 10),  # Target root (leader of caller's PGID, must NOT expand or killpg!)
            601: (600, 600, 10),  # Genuine child sharing caller's PGID
            602: (601, 600, 10),  # Genuine grandchild sharing caller's PGID
            603: (600, 600, 10),  # Descendant whose start ID is unreadable/empty -> skip on SIGTERM & SIGKILL
        }
        orig_is_dir = Path.is_dir

        def _fake_is_dir(p: Path) -> bool:
            if p == Path("/proc"):
                return True
            return orig_is_dir(p)

        fake_sigkill = 9
        sig_log: list[tuple[int, int]] = []
        killpg_log: list[tuple[int, int]] = []

        starts_case1 = {
            600: "st-600",
            601: "st-601",
            602: "st-602",
            603: "",  # Empty start ID -> must be skipped on SIGTERM and SIGKILL
            501: "st-501",
        }
        alive_pids = {500, 501, 600, 601, 602, 603}

        def _fake_kill_case1(pid: int, sig: int) -> None:
            sig_log.append((pid, sig))
            alive_pids.discard(pid)

        with mock.patch.object(resources.sys, "platform", "linux"), mock.patch.object(
            Path, "is_dir", autospec=True, side_effect=_fake_is_dir
        ), mock.patch.object(
            resources, "_linux_scan_proc", return_value=fake_table
        ), mock.patch.object(
            resources.os, "getpid", return_value=500
        ), mock.patch.object(
            resources.os, "getppid", return_value=1
        ), mock.patch.object(
            resources.os, "getpgrp", return_value=600, create=True
        ), mock.patch.object(
            resources.os, "getpgid", side_effect=lambda p: fake_table[p][1], create=True
        ), mock.patch.object(
            resources.os, "killpg", side_effect=lambda pg, s: killpg_log.append((pg, s)), create=True
        ), mock.patch.object(
            resources.os, "kill", side_effect=_fake_kill_case1
        ), mock.patch.object(
            resources.signal, "SIGKILL", fake_sigkill, create=True
        ), mock.patch.object(
            resources, "process_start_id", side_effect=lambda p: starts_case1.get(p, "")
        ), mock.patch.object(
            resources, "pid_is_alive", side_effect=lambda p, **_kw: p in alive_pids
        ):
            ok = resources.terminate_process_tree(600, expected_start_id="st-600", grace_sec=0.5)

        self.assertTrue(ok)
        # Never calls killpg on caller's PGID and never signals unrelated sibling 501 or empty-start 603.
        self.assertEqual(killpg_log, [])
        signaled_pids = [p for p, _s in sig_log]
        self.assertNotIn(501, signaled_pids)
        self.assertNotIn(603, signaled_pids)
        # Genuine child (601), grandchild (602), and root (600) sharing caller's PGID ARE signaled.
        sigterm_pids = [p for p, s in sig_log if s == signal.SIGTERM]
        self.assertEqual(set(sigterm_pids), {600, 601, 602})

        # Case 2: POSIX grace loop exits immediately (0 sleeps, 0 SIGKILLs) when process_start_id changes.
        root_only_table = {500: (1, 500, 10), 700: (500, 700, 10)}
        cur_start_700 = ["st-700-orig"]
        sig_log2: list[tuple[int, int]] = []
        sleep_calls: list[float] = []

        def _fake_kill_case2(pid: int, sig: int) -> None:
            sig_log2.append((pid, sig))
            if pid == 700 and sig == signal.SIGTERM:
                # PID immediately recycled to a brand-new process with a different start ID.
                cur_start_700[0] = "st-700-recycled"

        with mock.patch.object(resources.sys, "platform", "linux"), mock.patch.object(
            Path, "is_dir", autospec=True, side_effect=_fake_is_dir
        ), mock.patch.object(
            resources, "_linux_scan_proc", return_value=root_only_table
        ), mock.patch.object(
            resources.os, "getpid", return_value=500
        ), mock.patch.object(
            resources.os, "getppid", return_value=1
        ), mock.patch.object(
            resources.os, "getpgrp", return_value=500, create=True
        ), mock.patch.object(
            resources.os, "getpgid", side_effect=lambda p: root_only_table[p][1], create=True
        ), mock.patch.object(
            resources.os, "killpg", side_effect=lambda _pg, _s: None, create=True
        ), mock.patch.object(
            resources.os, "kill", side_effect=_fake_kill_case2
        ), mock.patch.object(
            resources.signal, "SIGKILL", fake_sigkill, create=True
        ), mock.patch.object(
            resources, "process_start_id", side_effect=lambda p: cur_start_700[0] if p == 700 else ""
        ), mock.patch.object(
            resources, "pid_is_alive", return_value=True
        ), mock.patch.object(
            resources.time, "sleep", side_effect=lambda sec: sleep_calls.append(sec)
        ):
            ok2 = resources.terminate_process_tree(700, expected_start_id="st-700-orig", grace_sec=5.0)

        self.assertTrue(ok2)
        self.assertEqual(sleep_calls, [])
        self.assertFalse(any(s == fake_sigkill for _p, s in sig_log2))

    def test_run_managed_subprocess_defaults_cap_joins_wd_before_job_close_and_skips_hung_stream_close(self) -> None:
        # Part A: defaults max_output_bytes=32*1024*1024 when rss_cap_mb > 0 and joins wd_thread before closing job handle.
        class _FakeFastPopen:
            communicate = subprocess.Popen.communicate

            def __init__(self, *_args: object, **_kwargs: object) -> None:
                self.pid = 71001
                self.returncode: int | None = 0
                self.stdout = io.BytesIO(b"hello\n")
                self.stderr = io.BytesIO(b"")
                self._handle = 0x1001

            def poll(self) -> int | None:
                return self.returncode

            def kill(self) -> None:
                self.returncode = 1

            def wait(self, timeout: float | None = None) -> int:
                return int(self.returncode or 0)

        observed_caps: list[int | None] = []
        real_drain = resources._drain_pipe_bounded

        def _spy_drain(stream: object, chunks: list[bytes], max_bytes: int | None, lock: threading.Lock | None = None) -> None:
            observed_caps.append(max_bytes)
            real_drain(stream, chunks, max_bytes, lock)

        teardown_order: list[str] = []
        real_thread_cls = threading.Thread

        class _TrackingThread(real_thread_cls):
            def __init__(self, *args: object, **kwargs: object) -> None:
                target = kwargs.get("target")
                self._is_wd = bool(target is not None and getattr(target, "__name__", "") == "_rss_watchdog")
                super().__init__(*args, **kwargs)  # type: ignore[arg-type]

            def join(self, timeout: float | None = None) -> None:
                super().join(timeout=timeout)
                if self._is_wd:
                    teardown_order.append("wd_joined")

        def _spy_close_job(handle: object) -> None:
            teardown_order.append(f"close_job:{handle}")

        with mock.patch.object(resources.sys, "platform", "win32"), mock.patch.object(
            resources.subprocess, "Popen", new=_FakeFastPopen
        ), mock.patch.object(
            resources, "_create_win_kill_on_close_job", return_value=0xBEEF
        ), mock.patch.object(
            resources, "_assign_win_job", return_value=True
        ), mock.patch.object(
            resources, "_close_win_handle", side_effect=_spy_close_job
        ), mock.patch.object(
            resources, "_win_tree_rss_mb", return_value=12.0
        ), mock.patch.object(
            resources, "process_start_id", return_value="s71001"
        ), mock.patch.object(
            resources, "_drain_pipe_bounded", side_effect=_spy_drain
        ), mock.patch.object(
            resources.threading, "Thread", _TrackingThread
        ):
            res = resources.run_managed_subprocess(["dummy"], rss_cap_mb=2048)

        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout, "hello\n")
        self.assertEqual(observed_caps, [32 * 1024 * 1024, 32 * 1024 * 1024])
        self.assertIn("wd_joined", teardown_order)
        self.assertIn(f"close_job:{0xBEEF}", teardown_order)
        self.assertLess(teardown_order.index("wd_joined"), teardown_order.index(f"close_job:{0xBEEF}"))

        # Part B: Aborted run joins wd_thread before closing job, skips stream.close() for hung reader, closes finished stream.
        release_hung = threading.Event()
        hung_reader_threads: list[threading.Thread] = []

        class _HungStream:
            def __init__(self) -> None:
                self.closed = False
                self.close_calls = 0

            def read(self, _n: int = -1) -> bytes:
                release_hung.wait(timeout=5.0)
                return b""

            def close(self) -> None:
                self.close_calls += 1
                self.closed = True

        class _FinishedStream:
            def __init__(self) -> None:
                self.closed = False
                self.close_calls = 0
                self._done = False

            def read(self, _n: int = -1) -> bytes:
                if not self._done:
                    self._done = True
                    return b"stderr-ok\n"
                return b""

            def close(self) -> None:
                self.close_calls += 1
                self.closed = True

        hung_out = _HungStream()
        done_err = _FinishedStream()

        class _FakeTimeoutPopen:
            communicate = subprocess.Popen.communicate

            def __init__(self, *_args: object, **_kwargs: object) -> None:
                self.pid = 71002
                self.returncode: int | None = None
                self.stdout = hung_out
                self.stderr = done_err
                self._handle = 0x1002

            def poll(self) -> int | None:
                return self.returncode

            def kill(self) -> None:
                self.returncode = 1

            def wait(self, timeout: float | None = None) -> int:
                self.returncode = 1
                return 1

        abort_order: list[str] = []

        class _FastJoinTrackingThread(real_thread_cls):
            def __init__(self, *args: object, **kwargs: object) -> None:
                target = kwargs.get("target")
                self._tname = getattr(target, "__name__", "") if target is not None else ""
                super().__init__(*args, **kwargs)  # type: ignore[arg-type]
                if self._tname == "_drain_pipe_bounded":
                    hung_reader_threads.append(self)

            def join(self, timeout: float | None = None) -> None:
                if self._tname == "_drain_pipe_bounded" and timeout is not None:
                    super().join(timeout=min(timeout, 0.02))
                else:
                    super().join(timeout=timeout)
                    if self._tname == "_rss_watchdog":
                        abort_order.append("wd_joined")

        def _drain_without_closing_stderr(
            stream: object,
            chunks: list[bytes],
            max_bytes: int | None,
            lock: threading.Lock | None = None,
        ) -> None:
            if stream is done_err:
                data = done_err.read(65536)
                if lock is not None:
                    with lock:
                        chunks.append(data)
                else:
                    chunks.append(data)
                # Intentionally leave done_err.closed == False so _join_and_close_readers must close it.
                return
            real_drain(stream, chunks, max_bytes, lock)

        self.addCleanup(
            lambda: (
                release_hung.set(),
                [t.join(timeout=2.0) for t in hung_reader_threads],
            )
        )

        cancelled_streams: list[object] = []
        with mock.patch.object(resources.sys, "platform", "win32"), mock.patch.object(
            resources.subprocess, "Popen", new=_FakeTimeoutPopen
        ), mock.patch.object(
            resources, "_create_win_kill_on_close_job", return_value=0xCAFE
        ), mock.patch.object(
            resources, "_assign_win_job", return_value=True
        ), mock.patch.object(
            resources, "_close_win_handle", side_effect=lambda h: abort_order.append(f"close_job:{h}")
        ), mock.patch.object(
            resources, "_win_tree_rss_mb", return_value=10.0
        ), mock.patch.object(
            resources, "process_start_id", return_value="s71002"
        ), mock.patch.object(
            resources, "terminate_process_tree", return_value=True
        ), mock.patch.object(
            resources, "_cancel_win_stream_io", side_effect=lambda s: cancelled_streams.append(s)
        ), mock.patch.object(
            resources, "_drain_pipe_bounded", side_effect=_drain_without_closing_stderr
        ), mock.patch.object(
            resources.threading, "Thread", _FastJoinTrackingThread
        ):
            res_to = resources.run_managed_subprocess(["dummy"], timeout=0.05, rss_cap_mb=2048)

        self.assertTrue(res_to.timed_out)
        self.assertEqual(res_to.returncode, 124)
        self.assertLess(abort_order.index("wd_joined"), abort_order.index(f"close_job:{0xCAFE}"))
        # Hung reader's stream was NOT closed while reader remained alive; finished reader's stream WAS closed.
        self.assertIn(hung_out, cancelled_streams)
        self.assertEqual(hung_out.close_calls, 0)
        self.assertEqual(done_err.close_calls, 1)
        self.assertTrue(done_err.closed)


# =============================================================================
# 4. daemon_ctl.py + tray.py
# =============================================================================


class DaemonCtlAndTraySafetyTests(_IsolatedBatch2TestCase):
    """Verify tray corrupt-record warning vs workspace error, boot drift stop, overseer children, and unverifiable records."""

    def test_tray_corrupt_submitter_record_warns_and_allows_quit_while_load_config_error_blocks_quit(self) -> None:
        (self.cfg.paths.daemons_dir / "submitter-1.json").write_text("{corrupt-json", encoding="utf-8")

        svc = mock.Mock()
        svc.load_config.return_value = self.cfg
        svc.stop_daemons.return_value = {"ok": True, "overseers": {"ok": True}, "pools": {"ok": True}}

        with mock.patch.object(tray, "inspect_workspace_readiness", return_value={"initialized": True}):
            snap = tray.collect_tray_snapshot(svc)

        self.assertIn("submitter-1", snap.status_warning)
        self.assertEqual(snap.workspace_error, "")

        if callable(getattr(tray, "Win32TrayController", None)):
            quit_ev = threading.Event()
            ctrl = tray.Win32TrayController(svc, on_open_ui=lambda: None, on_quit_gui=quit_ev.set)
            ctrl._hwnd = 0
            ctrl.refresh_now = lambda: None  # type: ignore[method-assign]

            with mock.patch.object(tray, "inspect_workspace_readiness", return_value={"initialized": True}), mock.patch.object(
                tray, "_logger"
            ):
                ctrl._dispatch_command(tray.IDM_QUIT_STOP, snap)
                self.assertTrue(quit_ev.wait(timeout=2.0), "Corrupt single daemon record must NOT block Tray Quit")
                self.assertTrue(ctrl._action_lock.acquire(timeout=2.0))
                ctrl._action_lock.release()
            svc.stop_daemons.assert_called_once()

            # Contrast: load_config() failure sets workspace_error and MUST block Quit.
            svc_bad = mock.Mock()
            svc_bad.load_config.side_effect = RuntimeError("fleet.config.json unreadable")
            quit_bad_ev = threading.Event()
            refreshed_ev = threading.Event()
            ctrl_bad = tray.Win32TrayController(svc_bad, on_open_ui=lambda: None, on_quit_gui=quit_bad_ev.set)
            ctrl_bad._hwnd = 0
            ctrl_bad.refresh_now = refreshed_ev.set  # type: ignore[method-assign]

            with mock.patch.object(tray, "_logger"):
                live_bad = ctrl_bad._safe_snapshot()
                self.assertIn("fleet.config.json unreadable", live_bad.workspace_error)
                self.assertEqual(live_bad.status_warning, "")

                ctrl_bad._dispatch_command(tray.IDM_QUIT_STOP, snap)
                self.assertTrue(refreshed_ev.wait(timeout=2.0))
                self.assertTrue(ctrl_bad._action_lock.acquire(timeout=2.0))
                ctrl_bad._action_lock.release()

            self.assertFalse(quit_bad_ev.is_set())
            svc_bad.stop_daemons.assert_not_called()
            self.assertIn("Could not verify workspace", ctrl_bad.last_error)

    def test_windows_boot_drift_preserves_daemon_record_and_allows_down_fleet_stop(self) -> None:
        rec_path = self.cfg.paths.daemons_dir / "refresher.json"
        rec_meta = {
            "name": "refresher",
            "kind": "refresher",
            "pid": 77701,
            "boot_id": "win-1700000000",
            "proc_start": "133500000000000701",
            "started_at": events.utc_now_iso(),
        }
        rec_path.write_text(json.dumps(rec_meta, indent=2) + "\n", encoding="utf-8")

        drifted_boot = "win-1700000600"  # 600s > 120s boot drift
        alive = [True]
        term_calls: list[tuple[int, str]] = []

        def _fake_probe(pid: int) -> str:
            return "alive" if (pid == 77701 and alive[0]) else "dead"

        def _fake_start(pid: int) -> str:
            return "133500000000000701" if (pid == 77701 and alive[0]) else ""

        def _fake_term(pid: int, *, expected_start_id: str = "", **_kwargs: object) -> bool:
            term_calls.append((pid, expected_start_id))
            if pid == 77701 and expected_start_id == "133500000000000701":
                alive[0] = False
                return True
            return False

        with mock.patch.object(resources.sys, "platform", "win32"), mock.patch.object(
            daemon_ctl.sys, "platform", "win32"
        ), mock.patch.object(
            resources, "host_boot_id", return_value=drifted_boot
        ), mock.patch.object(
            daemon_ctl, "host_boot_id", return_value=drifted_boot
        ), mock.patch.object(
            resources, "pid_probe_state", side_effect=_fake_probe
        ), mock.patch.object(
            resources, "process_start_id", side_effect=_fake_start
        ), mock.patch.object(
            daemon_ctl, "process_start_id", side_effect=_fake_start
        ), mock.patch.object(
            daemon_ctl, "terminate_process_tree", side_effect=_fake_term
        ):
            removed = daemon_ctl.cleanup_stale_daemon_records(self.cfg, include_core=True)
            self.assertEqual(removed, [])
            self.assertTrue(rec_path.exists())

            st = daemon_ctl.daemon_status(self.cfg, only="refresher")
            self.assertEqual(st["running_count"], 1)
            self.assertEqual(st["daemons"][0]["state"], "running")

            down_res = daemon_ctl.down_fleet(self.cfg, only="refresher", timeout_sec=0.15)

        self.assertTrue(down_res["ok"])
        self.assertEqual(term_calls, [(77701, "133500000000000701")])
        ref_entry = next(d for d in down_res["daemons"] if d["name"] == "refresher")
        self.assertEqual(ref_entry["status"], "stopped")
        self.assertFalse(ref_entry["reaped_stale"])
        self.assertFalse(rec_path.exists())

    def test_dead_overseer_record_with_live_child_terminates_child_in_cleanup_and_stop_named(self) -> None:
        cur_boot = "win-1700000000"
        rec_path = self.cfg.paths.daemons_dir / "overseer_codex.json"
        rec_payload = {
            "name": "overseer_codex",
            "kind": "overseer",
            "harness": "codex",
            "pid": 78001,
            "boot_id": cur_boot,
            "proc_start": "dead-parent-start",
            "child_pid": 78002,
            "child_boot_id": cur_boot,
            "child_proc_start": "live-child-start",
            "started_at": events.utc_now_iso(),
        }

        child_alive = [True]
        term_calls: list[tuple[int, str]] = []

        def _fake_probe(pid: int) -> str:
            if pid == 78002 and child_alive[0]:
                return "alive"
            return "dead"

        def _fake_start(pid: int) -> str:
            if pid == 78002 and child_alive[0]:
                return "live-child-start"
            return ""

        def _fake_term(pid: int, *, expected_start_id: str = "", **_kwargs: object) -> bool:
            term_calls.append((pid, expected_start_id))
            if pid == 78002 and expected_start_id == "live-child-start":
                child_alive[0] = False
                return True
            return False

        # Path 1: cleanup_stale_daemon_records(include_overseers=True) terminates verified child before unlinking.
        rec_path.write_text(json.dumps(rec_payload, indent=2) + "\n", encoding="utf-8")
        with mock.patch.object(resources, "host_boot_id", return_value=cur_boot), mock.patch.object(
            daemon_ctl, "host_boot_id", return_value=cur_boot
        ), mock.patch.object(
            resources, "_batch_proc_status", return_value=None
        ), mock.patch.object(
            daemon_ctl, "_batch_proc_status", return_value=None
        ), mock.patch.object(
            resources, "_linux_read_pid_stat", return_value=None
        ), mock.patch.object(
            resources, "pid_probe_state", side_effect=_fake_probe
        ), mock.patch.object(
            resources, "process_start_id", side_effect=_fake_start
        ), mock.patch.object(
            daemon_ctl, "process_start_id", side_effect=_fake_start
        ), mock.patch.object(
            daemon_ctl, "terminate_process_tree", side_effect=_fake_term
        ):
            removed = daemon_ctl.cleanup_stale_daemon_records(
                self.cfg,
                include_core=False,
                include_pools=False,
                include_overseers=True,
            )

        self.assertEqual(removed, ["overseer_codex.json"])
        self.assertEqual(term_calls, [(78002, "live-child-start")])
        self.assertFalse(rec_path.exists())

        # Path 2: stop_named_daemon(cfg, "overseer_codex") terminates verified child and reports kind="overseer".
        child_alive[0] = True
        term_calls.clear()
        rec_path.write_text(json.dumps(rec_payload, indent=2) + "\n", encoding="utf-8")
        with mock.patch.object(resources, "host_boot_id", return_value=cur_boot), mock.patch.object(
            daemon_ctl, "host_boot_id", return_value=cur_boot
        ), mock.patch.object(
            resources, "_batch_proc_status", return_value=None
        ), mock.patch.object(
            daemon_ctl, "_batch_proc_status", return_value=None
        ), mock.patch.object(
            resources, "_linux_read_pid_stat", return_value=None
        ), mock.patch.object(
            resources, "pid_probe_state", side_effect=_fake_probe
        ), mock.patch.object(
            resources, "process_start_id", side_effect=_fake_start
        ), mock.patch.object(
            daemon_ctl, "process_start_id", side_effect=_fake_start
        ), mock.patch.object(
            daemon_ctl, "terminate_process_tree", side_effect=_fake_term
        ):
            stop_res = daemon_ctl.stop_named_daemon(self.cfg, "overseer_codex", timeout_sec=0.2)

        self.assertTrue(stop_res["ok"])
        self.assertEqual(stop_res["kind"], "overseer")
        self.assertEqual(stop_res["status"], "stopped")
        self.assertEqual(stop_res.get("child_pid"), 78002)
        self.assertTrue(stop_res.get("stopped_child"))
        self.assertEqual(term_calls, [(78002, "live-child-start")])
        self.assertFalse(rec_path.exists())

    def test_unverifiable_records_preserved_ctl_lock_threshold_and_up_fleet_surfaces_unverifiable(self) -> None:
        ddir = self.cfg.paths.daemons_dir
        cur_boot = resources.host_boot_id() or "win-1700000000"
        old_mtime = time.time() - 120.0  # > 60s core threshold

        mcp_rec = ddir / "mcp.json"
        pool_rec = ddir / "pool_default_a.json"
        ov_rec = ddir / "overseer_codex.json"
        for p, pid_val, kind_val in (
            (mcp_rec, 79001, "mcp"),
            (pool_rec, 79002, "pool"),
            (ov_rec, 79003, "overseer"),
        ):
            p.write_text(
                json.dumps(
                    {
                        "name": p.stem,
                        "kind": kind_val,
                        "pid": pid_val,
                        "boot_id": cur_boot,
                        "proc_start": f"unv-{pid_val}",
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            os.utime(p, (old_mtime, old_mtime))

        unverif_pids = {79001, 79002, 79003, 79004, 79010}

        def _status_for_meta(meta: dict[str, object], **_kwargs: object) -> str:
            if meta.get("pid") in unverif_pids:
                return "unverifiable"
            return "alive" if meta.get("pid") == os.getpid() else "dead"

        healthy_mcp_ep = {
            "pid": 79001,
            "host": "127.0.0.1",
            "port": 18888,
            "solver_url": "http://127.0.0.1:18888/mcp/solver",
            "overseer_url": "http://127.0.0.1:18888/mcp/overseer",
            "solver_token": "tok-solver",
            "overseer_token": "tok-overseer",
        }

        skipped: list[str] = []
        with mock.patch.object(daemon_ctl, "host_boot_id", return_value=cur_boot), mock.patch.object(
            daemon_ctl, "_owner_status", side_effect=_status_for_meta
        ), mock.patch.object(
            daemon_ctl, "lock_owner_status", side_effect=_status_for_meta
        ), mock.patch.object(
            daemon_ctl, "read_live_shared_mcp_endpoint", return_value=healthy_mcp_ep
        ):
            removed = daemon_ctl.cleanup_stale_daemon_records(
                self.cfg,
                include_core=True,
                include_pools=True,
                include_overseers=True,
                skipped_unverifiable=skipped,
            )

        self.assertEqual(removed, [])
        self.assertTrue(mcp_rec.exists())
        self.assertTrue(pool_rec.exists())
        self.assertTrue(ov_rec.exists())
        self.assertIn("pool_default_a.json", skipped)
        self.assertIn("overseer_codex.json", skipped)

        # Verify .ctl.lock unverifiable stale threshold >= 300s both structurally and behaviorally.
        self.assertGreaterEqual(daemon_ctl._UNVERIFIABLE_LOCK_STALE_SEC, 300.0)
        ctl_lock = ddir / daemon_ctl._CTL_LOCK_NAME
        ctl_lock.write_text(
            json.dumps({"pid": 79004, "boot_id": cur_boot, "proc_start": "unv-79004", "token": "other-tok"}),
            encoding="utf-8",
        )
        os.utime(ctl_lock, (time.time() - 120.0, time.time() - 120.0))

        with mock.patch.object(daemon_ctl, "lock_owner_status", side_effect=_status_for_meta):
            with self.assertRaises(TimeoutError):
                with daemon_ctl._daemon_ctl_lock(self.cfg, timeout_sec=0.15):
                    pass
            # Once aged past >= 300s, _daemon_ctl_lock reaps and acquires cleanly.
            os.utime(ctl_lock, (time.time() - 360.0, time.time() - 360.0))
            with daemon_ctl._daemon_ctl_lock(self.cfg, timeout_sec=0.5):
                self.assertTrue(ctl_lock.exists())

        # up_fleet surfaces "unverifiable" cleanly without spawning or unlinking the existing record.
        ref_rec = ddir / "refresher.json"
        ref_rec.write_text(
            json.dumps(
                {
                    "name": "refresher",
                    "kind": "refresher",
                    "pid": 79010,
                    "boot_id": cur_boot,
                    "proc_start": "unv-79010",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        with mock.patch.object(daemon_ctl, "_owner_status", side_effect=_status_for_meta), mock.patch.object(
            daemon_ctl, "lock_owner_status", side_effect=_status_for_meta
        ), mock.patch.object(
            daemon_ctl, "_spawn_detached_with_meta", side_effect=AssertionError("must not spawn when unverifiable")
        ):
            up_res = daemon_ctl.up_fleet(self.cfg, only="refresher", startup_wait_sec=0.05)

        self.assertFalse(up_res["ok"])
        self.assertEqual(len(up_res["daemons"]), 1)
        d0 = up_res["daemons"][0]
        self.assertEqual(d0["status"], "unverifiable")
        self.assertEqual(d0["state"], "unverifiable")
        self.assertTrue(d0["unverifiable"])
        self.assertTrue(any("unverifiable" in w.lower() for w in up_res.get("warnings") or []))
        self.assertTrue(ref_rec.exists())


# =============================================================================
# 5. hygiene.py & extras/windows/local_orphan_guard.ps1
# =============================================================================


class HygieneAndOrphanGuardTests(_IsolatedBatch2TestCase):
    """Verify Win32 direct termination, runaway scratch reaping filters, Step 6 halt/provision skips, and PS1 guard."""

    def test_terminate_verified_pid_on_windows_uses_win32_helper_never_taskkill(self) -> None:
        with mock.patch.object(hygiene.sys, "platform", "win32"), mock.patch.object(
            resources, "_win_terminate_process", return_value=True
        ) as m_win_term, mock.patch.object(
            hygiene.subprocess, "run", side_effect=AssertionError("must never invoke taskkill or subprocess.run")
        ), mock.patch.object(
            hygiene.subprocess, "Popen", side_effect=AssertionError("must never invoke taskkill or subprocess.Popen")
        ):
            self.assertTrue(hygiene._terminate_verified_pid(81001, expected_start="ft-81001"))
            m_win_term.assert_called_once_with(81001, expected_start_id="ft-81001")

            # Empty start ID and protected PIDs must be rejected without calling _win_terminate_process.
            m_win_term.reset_mock()
            self.assertFalse(hygiene._terminate_verified_pid(81001, expected_start=""))
            self.assertFalse(hygiene._terminate_verified_pid(os.getpid(), expected_start="ft-self"))
            self.assertFalse(hygiene._terminate_verified_pid(1, expected_start="ft-init"))
            m_win_term.assert_not_called()

    def test_reap_runaway_solver_scratch_procs_scoping_and_protections(self) -> None:
        # 1. Disabled via orphan_guard_enabled=False -> returns immediately without scanning.
        self.cfg.data.setdefault("hygiene", {})["orphan_guard_enabled"] = False
        with mock.patch.object(
            hygiene, "_list_procs_with_cpu", side_effect=AssertionError("must skip scan when disabled")
        ):
            self.assertEqual(hygiene._reap_runaway_solver_scratch_procs(self.cfg), [])
        self.cfg.data["hygiene"]["orphan_guard_enabled"] = True

        # 2. Setup live records for pool daemon, core daemon, overseer daemon, and compile slot.
        cur_boot = resources.host_boot_id() or "win-1700000000"
        ddir = self.cfg.paths.daemons_dir
        (ddir / "pool_default_a.json").write_text(
            json.dumps({"pid": 82010, "kind": "pool", "boot_id": cur_boot, "proc_start": "2000"}),
            encoding="utf-8",
        )
        (ddir / "submitter.json").write_text(
            json.dumps({"pid": 82020, "kind": "submitter", "boot_id": cur_boot, "proc_start": "3000"}),
            encoding="utf-8",
        )
        (ddir / "overseer_codex.json").write_text(
            json.dumps({"pid": 82030, "kind": "overseer", "boot_id": cur_boot, "proc_start": "3100"}),
            encoding="utf-8",
        )
        self.cfg.paths.slots_dir.mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.slots_dir / "slot_00.lock").write_text(
            json.dumps({"pid": 82040, "boot_id": cur_boot, "proc_start": "3200", "token": "slot-t"}),
            encoding="utf-8",
        )

        scratch_a = self.cfg.paths.worker_scratch("a")
        workers_old_scratch = self.ws / "workers-old" / "solver-a" / "scratch"
        other_ws_scratch = self.tmp_root / "other_ws" / "workers" / "solver-a" / "scratch"

        fake_procs = [
            # Live pool daemon itself (even if cmdline references scratch, must be protected directly).
            {
                "pid": 82010,
                "ppid": 1,
                "cpu_sec": 500.0,
                "cmdline": f'python "{scratch_a / "pool_entry.py"}"',
                "proc_start": "2000",
            },
            # Scratch driver spawned under pool daemon (low CPU itself, parent of runaway mp_spawn child).
            {
                "pid": 82011,
                "ppid": 82010,
                "cpu_sec": 12.0,
                "cmdline": f'python "{scratch_a / "brute_driver.py"}"',
                "proc_start": "2010",
            },
            # Runaway multiprocessing.spawn child of pool daemon's scratch script -> MUST BE REAPED.
            {
                "pid": 82012,
                "ppid": 82011,
                "cpu_sec": 95.0,
                "cmdline": 'python -c "from multiprocessing.spawn import spawn_main; spawn_main(tracker_fd=3)"',
                "proc_start": "2020",
            },
            # Non-Python executable targeting scratch -> MUST BE REJECTED.
            {
                "pid": 82050,
                "ppid": 1,
                "cpu_sec": 500.0,
                "cmdline": f'bash "{scratch_a / "script.py"}"',
                "proc_start": "4000",
            },
            # Cross-workspace workers-old prefix escape -> MUST BE REJECTED.
            {
                "pid": 82051,
                "ppid": 1,
                "cpu_sec": 500.0,
                "cmdline": f'python "{workers_old_scratch / "hog.py"}"',
                "proc_start": "4010",
            },
            # Distinct sibling workspace -> MUST BE REJECTED.
            {
                "pid": 82052,
                "ppid": 1,
                "cpu_sec": 500.0,
                "cmdline": f'python "{other_ws_scratch / "hog.py"}"',
                "proc_start": "4020",
            },
            # Protected scratch/keep/ script and its mp_spawn child -> BOTH MUST BE SKIPPED.
            {
                "pid": 82053,
                "ppid": 1,
                "cpu_sec": 500.0,
                "cmdline": f'python "{scratch_a / "keep" / "long_eval.py"}"',
                "proc_start": "4030",
            },
            {
                "pid": 82054,
                "ppid": 82053,
                "cpu_sec": 200.0,
                "cmdline": 'python -c "from multiprocessing.spawn import spawn_main; spawn_main(tracker_fd=4)"',
                "proc_start": "4040",
            },
            # Core submitter daemon & descendant -> PROTECTED.
            {"pid": 82020, "ppid": 1, "cpu_sec": 10.0, "cmdline": "python -m lts_fleet submitter", "proc_start": "3000"},
            {
                "pid": 82021,
                "ppid": 82020,
                "cpu_sec": 300.0,
                "cmdline": f'python "{scratch_a / "sub_child.py"}"',
                "proc_start": "3010",
            },
            # Overseer daemon & descendant -> PROTECTED.
            {"pid": 82030, "ppid": 1, "cpu_sec": 10.0, "cmdline": "python -m lts_fleet overseer", "proc_start": "3100"},
            {
                "pid": 82031,
                "ppid": 82030,
                "cpu_sec": 300.0,
                "cmdline": f'python "{scratch_a / "ov_child.py"}"',
                "proc_start": "3110",
            },
            # Compile-slot holder & descendant -> PROTECTED.
            {"pid": 82040, "ppid": 1, "cpu_sec": 10.0, "cmdline": "lake build", "proc_start": "3200"},
            {
                "pid": 82041,
                "ppid": 82040,
                "cpu_sec": 300.0,
                "cmdline": f'python "{scratch_a / "slot_child.py"}"',
                "proc_start": "3210",
            },
        ]

        start_map = {int(p["pid"]): str(p["proc_start"]) for p in fake_procs}
        children_map = hygiene._build_children_map(fake_procs)
        terminated: list[tuple[int, str]] = []

        def _fake_os_desc(roots: set[int]) -> tuple[set[int], bool]:
            return hygiene._expand_descendant_pids(roots, children_map), True

        def _fake_term(pid: int, *, expected_start_id: str = "", **_kwargs: object) -> bool:
            terminated.append((pid, expected_start_id))
            return True

        with mock.patch.object(hygiene, "_list_procs_with_cpu", return_value=fake_procs), mock.patch.object(
            hygiene, "lock_owner_is_alive", side_effect=lambda m, **_kw: int(m.get("pid") or 0) in start_map
        ), mock.patch.object(
            hygiene, "process_start_id", side_effect=lambda p: start_map.get(p, "")
        ), mock.patch.object(
            hygiene, "_os_descendant_pids", side_effect=_fake_os_desc
        ), mock.patch.object(
            hygiene, "terminate_process_tree", side_effect=_fake_term
        ):
            reaped = hygiene._reap_runaway_solver_scratch_procs(self.cfg, max_cpu_sec=60.0, state={}, now=time.time())

        self.assertEqual(terminated, [(82012, "2020")])
        self.assertEqual(len(reaped), 1)
        self.assertEqual(reaped[0]["pid"], 82012)
        self.assertEqual(reaped[0]["worker"], "a")
        self.assertEqual(reaped[0]["kind"], "mp_spawn")

    def test_run_hygiene_tick_skips_step6_when_paused_or_provision_lock_live(self) -> None:
        paused_flag = self.cfg.paths.claims_dir / "PAUSED.flag"
        prov_lock = self.cfg.paths.claims_dir / ".provision.lock"

        def _fake_audit(cfg_arg: FleetConfig, **_kwargs: object) -> dict[str, object]:
            return {
                "workers": [],
                "fleet_flags": [],
                "halt": claims.halt_state(cfg_arg),
                "window_minutes": 20,
            }

        # Case 1: PAUSED.flag active -> Step 6 orphan guard enforcement skipped.
        paused_flag.write_text("paused for check\n", encoding="utf-8")
        with mock.patch.object(
            hygiene, "sweep_worker_orphans", side_effect=AssertionError("Step 6 must not run while PAUSED.flag active")
        ) as m_sweep_paused, mock.patch(
            "lts_fleet.overseer.run_audit", side_effect=_fake_audit
        ), mock.patch(
            "lts_fleet.overseer.run_race_check", return_value={"collisions": []}
        ), mock.patch(
            "lts_fleet.step_back_critic.should_spawn_critic", return_value=False
        ):
            snap_paused = hygiene.run_hygiene_tick(self.cfg, force_all=True)

        m_sweep_paused.assert_not_called()
        og_paused = snap_paused["hygiene"]["orphan_guard"]
        self.assertFalse(og_paused["ran"])
        self.assertFalse(og_paused["enforce"])
        self.assertTrue(og_paused["skipped"])
        self.assertIn("halted", og_paused["reason"])
        paused_flag.unlink()

        # Case 2: Live .provision.lock active -> Step 6 orphan guard enforcement skipped.
        prov_lock.write_text(
            json.dumps(
                {
                    "pid": os.getpid(),
                    "boot_id": resources.host_boot_id(),
                    "proc_start": resources.process_start_id(os.getpid()),
                }
            )
            + "\n",
            encoding="utf-8",
        )
        with mock.patch.object(
            hygiene, "sweep_worker_orphans", side_effect=AssertionError("Step 6 must not run while .provision.lock live")
        ) as m_sweep_prov, mock.patch(
            "lts_fleet.overseer.run_audit", side_effect=_fake_audit
        ), mock.patch(
            "lts_fleet.overseer.run_race_check", return_value={"collisions": []}
        ), mock.patch(
            "lts_fleet.step_back_critic.should_spawn_critic", return_value=False
        ):
            snap_prov = hygiene.run_hygiene_tick(self.cfg, force_all=True)

        m_sweep_prov.assert_not_called()
        og_prov = snap_prov["hygiene"]["orphan_guard"]
        self.assertFalse(og_prov["ran"])
        self.assertFalse(og_prov["enforce"])
        self.assertTrue(og_prov["skipped"])
        self.assertIn("provision_lock_live", og_prov["reason"])
        prov_lock.unlink()

        # Control: neither flag active -> Step 6 runs with enforce=True.
        with mock.patch.object(
            hygiene,
            "sweep_worker_orphans",
            return_value={"ran": True, "enforce": True, "flagged": [], "reaped": []},
        ) as m_sweep_active, mock.patch(
            "lts_fleet.overseer.run_audit", side_effect=_fake_audit
        ), mock.patch(
            "lts_fleet.overseer.run_race_check", return_value={"collisions": []}
        ), mock.patch(
            "lts_fleet.step_back_critic.should_spawn_critic", return_value=False
        ):
            snap_active = hygiene.run_hygiene_tick(self.cfg, force_all=True)

        m_sweep_active.assert_called_once_with(self.cfg, enforce=True)
        og_active = snap_active["hygiene"]["orphan_guard"]
        self.assertTrue(og_active["ran"])
        self.assertTrue(og_active["enforce"])

    def test_local_orphan_guard_ps1_contains_zero_taskkill_invocations(self) -> None:
        ps1_path = REPO_ROOT / "extras" / "windows" / "local_orphan_guard.ps1"
        self.assertTrue(ps1_path.is_file(), f"Missing script: {ps1_path}")
        content = ps1_path.read_text(encoding="utf-8")
        self.assertIsNone(
            re.search(r"\btaskkill(?:\.exe)?\b", content, flags=re.IGNORECASE),
            "extras/windows/local_orphan_guard.ps1 must contain zero taskkill invocations",
        )
        self.assertIn("TerminateProcessTree", content)


if __name__ == "__main__":
    unittest.main()
