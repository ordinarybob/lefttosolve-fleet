"""Comprehensive offline orchestration & 16-CLI-subcommand test suite (D1.15)."""
from __future__ import annotations

import contextlib
import gc
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import warnings
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from lts_fleet.backend import (
    CompileRequest,
    CompileResult,
    QueueRefreshRequest,
    QueueRefreshResult,
    VerifyRequest,
    VerifyResult,
)
from lts_fleet.claims import claim_problem, find_fleet_skip, find_raced_cache, list_active_locks
from lts_fleet.cli import (
    _acquire_refresher_singleton_lock,
    _release_refresher_singleton_lock,
    main as cli_main,
)
from lts_fleet.config import (
    MAX_WORKERS,
    FleetConfig,
    default_worker_names,
    is_valid_github_handle,
    normalize_worker_id,
)
from lts_fleet import daemon_ctl as daemon_ctl_mod
from lts_fleet.daemon_ctl import (
    _rotate_log_if_needed,
    daemon_status,
    down_fleet,
    restart_fleet,
    up_fleet,
)
from lts_fleet.discover import (
    _count_hypotheses_in_file,
    _load_settled_known_ids,
    next_targets,
    refresh_root_queue,
    refresh_tree_queue,
)
from lts_fleet.events import log_event, post_inbox_message, read_inbox, utc_now_iso
from lts_fleet.http_util import (
    download_file,
    http_get_text,
    query_desk_taken,
    query_pending_earliest_status,
    release_desk_lease,
)
from lts_fleet.lean_ops import compile_lean_file, prerequisite_chain, stage_target
from lts_fleet.overseer import pause_fleet, resume_fleet, run_audit, run_race_check
from lts_fleet.resources import (
    HostSnapshot,
    compute_budget,
    host_boot_id,
    pid_is_alive,
    process_start_id,
    run_managed_subprocess,
)
from lts_fleet.setup_init import (
    _materialize_workspace_assets,
    _needs_self_contained_bwrap_checkout,
    _provision_worktree,
    _rmtree_safe,
    generate_ready_prompts,
    run_doctor,
    run_init,
)
from lts_fleet.submitter import _ShutdownSignal, handoff_proof, run_atomic_submit, run_submitter_daemon

_ENV_KEYS = (
    "OMA_GITHUB_HANDLE",
    "LTS_AGGRESSIVENESS",
    "LTS_FLEET_CONFIG",
    "OMA_SUBMIT",
    "OMA_SUBMIT_KEY",
    "ELAN_HOME",
)


class _StubBackend:
    """Deterministic stub backend recording compile/verify/refresh calls."""

    name = "stub-remote"

    def __init__(self, cfg: FleetConfig, options: dict | None = None):
        self.cfg = cfg
        self.options = options or {}
        self.compile_reqs: list[CompileRequest] = []
        self.verify_reqs: list[VerifyRequest] = []
        self.refresh_reqs: list[QueueRefreshRequest] = []
        self.verify_handler = None
        self.compile_handler = None

    def compile(self, req: CompileRequest) -> CompileResult:
        self.compile_reqs.append(req)
        if self.compile_handler is not None:
            return self.compile_handler(req)
        if req.olean_out is not None:
            req.olean_out.parent.mkdir(parents=True, exist_ok=True)
            req.olean_out.write_bytes(b"OLEAN_OK")
        return CompileResult(0, 0.01, 0.0, "", [], self.name)

    def verify(self, req: VerifyRequest) -> VerifyResult:
        self.verify_reqs.append(req)
        if self.verify_handler is not None:
            return self.verify_handler(req)
        # Simulate oma.sh submit appending to queue.tsv when check_only is False
        if not req.check_only:
            bdir = req.oma_dir / ".oma" / "batch"
            bdir.mkdir(parents=True, exist_ok=True)
            rel = f"reductions/{req.problem_id}.lean" if ".R" in req.problem_id and not req.problem_id.split(".")[-1].startswith("H") else f"proofs/{req.problem_id}.lean"
            with (bdir / "queue.tsv").open("a", encoding="utf-8", newline="\n") as fh:
                fh.write(f"{rel}\tabc123\n")
        return VerifyResult(0, 0.01, 0.0, "ok", self.name)

    def refresh_queues(self, req: QueueRefreshRequest) -> QueueRefreshResult:
        self.refresh_reqs.append(req)
        # Write minimal valid queues matching discover.py schema so discover next succeeds
        if "tree" in req.kinds:
            self.cfg.paths.tree_queue.parent.mkdir(parents=True, exist_ok=True)
            self.cfg.paths.tree_queue.write_text(
                json.dumps(
                    {
                        "refreshed_epoch": int(time.time()),
                        "items": [
                            {
                                "tier": "P1_curated_catalog",
                                "priority": 1,
                                "rid": "stub-prob.R1",
                                "root": "stub-prob",
                                "kind": "known",
                                "depth": 1,
                                "total_h": 2,
                                "done_hs": ["H2"],
                                "open_hs": ["H1"],
                                "targets": ["stub-prob.R1.H1"],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
        if "root" in req.kinds:
            self.cfg.paths.root_queue.parent.mkdir(parents=True, exist_ok=True)
            self.cfg.paths.root_queue.write_text(
                json.dumps({"refreshed_epoch": int(time.time()), "items": []}),
                encoding="utf-8",
            )
        return QueueRefreshResult({"P1_curated_catalog": 1}, {}, 0.01, self.name)

    def health_check(self) -> tuple[bool, str]:
        return True, "stub online"


class FleetOrchestrationTests(unittest.TestCase):
    def setUp(self) -> None:
        clean_env = {k: v for k, v in os.environ.items() if k not in _ENV_KEYS}
        ep = mock.patch.dict(os.environ, clean_env, clear=True)
        ep.start()
        self.addCleanup(ep.stop)

        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.ws = Path(self._tmp.name)
        self.cfg_path = self.ws / "fleet.config.json"
        self.cfg = FleetConfig(
            {
                "github_handle": "testuser",
                "workspace_dir": str(self.ws),
                "worker_count": 3,
                "worker_names": ["a", "b", "c"],
                "submitter_count": 2,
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
            (self.cfg.paths.worker_fc(w)).mkdir(parents=True, exist_ok=True)
            (self.cfg.paths.worker_scratch(w)).mkdir(parents=True, exist_ok=True)
        for sname in ("submitter", "submitter-2"):
            (self.cfg.paths.submitter_oma(sname) / "proofs").mkdir(parents=True, exist_ok=True)
            (self.cfg.paths.submitter_oma(sname) / "reductions").mkdir(parents=True, exist_ok=True)
            (self.cfg.paths.submitter_oma(sname) / ".oma" / "batch").mkdir(parents=True, exist_ok=True)
            (self.cfg.paths.submitter_fc(sname)).mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.oma_root / "data").mkdir(parents=True, exist_ok=True)

    # ---------- Config & setup_init ----------

    def test_config_worker_count_submitter_names_and_corrupt_recovery(self) -> None:
        c = FleetConfig({"worker_count": 6, "submitter_count": 2, "github_handle": "YOUR_GITHUB_HANDLE"}, self.cfg_path)
        self.assertEqual(c.worker_names, ["a", "b", "c", "d", "e", "f"])
        self.assertEqual(c.submitter_names, ["submitter", "submitter-2"])
        self.assertEqual(c.github_handle, "")
        self.assertFalse(is_valid_github_handle("YOUR_GITHUB_HANDLE"))
        self.assertTrue(is_valid_github_handle("ordinarybob"))
        self.assertEqual(normalize_worker_id("worker-b"), "b")
        self.assertEqual(normalize_worker_id("solver-c"), "c")
        with self.assertRaises(ValueError):
            normalize_worker_id("../evil")

        # Resolve OMA env: no dead OMA_SUBMIT_KEY, OMA_BATCH_MAX toggle
        env_dis = self.cfg.resolve_oma_env(self.cfg.paths.worker_fc("a"), disable_auto_send=True)
        self.assertNotIn("OMA_SUBMIT_KEY", env_dis)
        self.assertEqual(env_dis["OMA_BATCH_MAX"], "999999")
        self.assertEqual(env_dis["OMA_BATCH_MINUTES"], "999999")

        # X1.10: corrupt fleet.config.json handled gracefully without traceback
        bad_cfg = self.ws / "corrupt.json"
        bad_cfg.write_text("{truncated", encoding="utf-8")
        with self.assertRaises(ValueError):
            FleetConfig.load(explicit_path=str(bad_cfg), allow_corrupt=False)
        loaded = FleetConfig.load(explicit_path=str(bad_cfg), allow_corrupt=True)
        self.assertTrue(bool(loaded.load_error))

        # CLI returns exit 2 cleanly on corrupt config for regular commands
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = cli_main(["--config", str(bad_cfg), "status"])
        self.assertEqual(rc, 2)
        self.assertIn("ERROR:", err.getvalue())

    def test_setup_init_non_interactive_and_doctor_backend_checks(self) -> None:
        ws2 = self.ws / "init_ws"
        ws2.mkdir()
        cfg2 = FleetConfig({"workspace_dir": str(ws2), "github_handle": ""}, ws2 / "fleet.config.json")
        # Non-interactive without valid handle must fail
        out = io.StringIO()
        with mock.patch("lts_fleet.setup_init.probe_host", return_value=HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0)), \
             mock.patch("lts_fleet.setup_init.subprocess.check_output", side_effect=OSError("no gh")), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            rc_fail = run_init(cfg2, non_interactive=True, skip_clone=True)
        self.assertEqual(rc_fail, 2)

        # Non-interactive with valid handle succeeds and writes fleet.config.json + submit.env
        with mock.patch("lts_fleet.setup_init.probe_host", return_value=HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0)), \
             contextlib.redirect_stdout(out):
            rc_ok = run_init(cfg2, handle="alice", aggressiveness="balanced", workers=2, submitters=1, non_interactive=True, skip_clone=True)
        self.assertEqual(rc_ok, 0)
        self.assertTrue((ws2 / "fleet.config.json").is_file())
        self.assertTrue((ws2 / "submit.env").is_file())
        self.assertNotIn("OMA_SUBMIT_KEY", (ws2 / "submit.env").read_text(encoding="utf-8"))

        # B1.29: doctor fails on invalid backend.provider and reports stale locks
        self.cfg.data["backend"] = {"provider": "bad.mod:Missing"}
        doc_out = io.StringIO()
        with mock.patch("lts_fleet.setup_init.probe_host", return_value=HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0)), \
             contextlib.redirect_stdout(doc_out):
            rc_doc = run_doctor(self.cfg)
        self.assertEqual(rc_doc, 1)
        self.assertIn("failed to load", doc_out.getvalue())

    # ---------- HTTP util & overseer race-check ----------

    def test_http_util_utf8_chunking_backoff_taken_and_lease_release(self) -> None:
        # C1.3: strict UTF-8 decoding (preserves ℝ without cp1252 crash)
        fake_cp = mock.Mock(
            returncode=0,
            stdout="HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\ntheorem x : ℝ := sorry\n200\n".encode("utf-8"),
            stderr=b"",
        )
        with mock.patch("lts_fleet.http_util._curl_bin", return_value="curl"), \
             mock.patch("lts_fleet.http_util.subprocess.run", return_value=fake_cp):
            code, body = http_get_text("https://example.invalid/x", cfg=self.cfg)
        self.assertEqual(code, 200)
        self.assertIn("ℝ", body)

        # X1.12: download_file rejects empty body and writes atomically on non-empty body
        dst = self.ws / "dl.lean"
        with mock.patch("lts_fleet.http_util.http_get_text", return_value=(200, "   ")):
            self.assertFalse(download_file("https://example.invalid/empty", dst, cfg=self.cfg))
            self.assertFalse(dst.exists())
        with mock.patch("lts_fleet.http_util.http_get_text", return_value=(200, "theorem t : True := trivial\n")):
            self.assertTrue(download_file("https://example.invalid/ok", dst, cfg=self.cfg))
            self.assertTrue(dst.is_file())

        # C1.21: literal commas, 5800-char URL budget chunking, omits invalid YOUR_GITHUB_HANDLE
        seen_urls: list[str] = []

        def _fake_http(url: str, **kwargs):
            seen_urls.append(url)
            return 200, json.dumps({"earliest": {}})

        long_paths = [f"proofs/{'x' * 190}_{i:02d}.lean" for i in range(40)]
        with mock.patch("lts_fleet.http_util.http_get_text", side_effect=_fake_http):
            _, ok, _ = query_pending_earliest_status(long_paths, github_handle="YOUR_GITHUB_HANDLE", cfg=self.cfg, use_cache=False)
        self.assertTrue(ok)
        self.assertGreaterEqual(len(seen_urls), 2)
        for u in seen_urls:
            self.assertLess(len(u), 6000)
            self.assertIn(",", u)
            self.assertNotIn("%2C", u)
            self.assertNotIn("YOUR_GITHUB_HANDLE", u)

        # C1.33: HTTP 429 Retry-After aborts remaining chunks and sets shared backoff
        call_count = 0

        def _fake_429(cmd, **kwargs):
            nonlocal call_count
            call_count += 1
            return mock.Mock(
                returncode=0,
                stdout=b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 60\r\n\r\nrate limited\n429\n",
                stderr=b"",
            )

        with mock.patch("lts_fleet.http_util._curl_bin", return_value="curl"), \
             mock.patch("lts_fleet.http_util.subprocess.run", side_effect=_fake_429):
            _, ok429, err429 = query_pending_earliest_status(long_paths, github_handle="testuser", cfg=self.cfg, use_cache=False)
        self.assertFalse(ok429)
        self.assertEqual(call_count, 1)  # aborted remaining chunks immediately!
        self.assertIn("429", err429)
        # Immediate follow-up respects shared backoff (zero new curl calls)
        with mock.patch("lts_fleet.http_util._curl_bin", return_value="curl"), \
             mock.patch("lts_fleet.http_util.subprocess.run", side_effect=_fake_429):
            _, ok_b, _ = query_pending_earliest_status(["proofs/a.lean"], github_handle="testuser", cfg=self.cfg, use_cache=False)
        self.assertFalse(ok_b)
        self.assertEqual(call_count, 1)
        (self.cfg.paths.claims_dir / "api_backoff.json").unlink(missing_ok=True)

        # C1.21: query_desk_taken parses taken states & ignores own handle
        taken_resp = json.dumps(
            {
                "taken": {
                    "p1": {"state": "site", "by": "rival"},
                    "p2": {"state": "pr", "by": "testuser", "pr": 99},
                    "p3": {"state": "on_main", "by": "alice"},
                }
            }
        )
        with mock.patch("lts_fleet.http_util.http_get_text", return_value=(200, taken_resp)):
            tmap, tok, _ = query_desk_taken(["p1", "p2", "p3"], github_handle="testuser", cfg=self.cfg)
        self.assertTrue(tok)
        self.assertIn("p1", tmap)
        self.assertIn("p3", tmap)

        # C1.18: release_desk_lease strict response validation
        for code, body, expect in (
            (200, '{"ok": true, "stored": true}', True),
            (200, '{"ok": true, "degraded": true}', False),
            (202, '{"ok": true}', False),
            (409, '{"error": "not_active"}', True),
            (500, '{"error": "boom"}', False),
        ):
            with mock.patch("lts_fleet.http_util.http_get_text", return_value=(code, body)):
                self.assertEqual(release_desk_lease("uuid-1", cfg=self.cfg), expect, (code, body))

    def test_overseer_race_check_fail_closed_no_skip_poison_and_dedup(self) -> None:
        claim_problem(self.cfg, "a", "mo-live.R1.H1", skip_remote_check=True)
        # Plant an ownerless lock too (X1.13)
        (self.cfg.paths.claims_dir / "mo-ghost.lock").write_text(json.dumps({"problem": "mo-ghost"}), encoding="utf-8")

        # 1. API failure -> unverified (NEVER clean), refuses --touch-unraced (D1.10)
        lp = self.cfg.paths.claims_dir / "mo-live.R1.H1.lock"
        old_t = time.time() - 600
        os.utime(lp, (old_t, old_t))
        with mock.patch("lts_fleet.overseer.check_live_race_status", return_value=({}, False, "HTTP 503")):
            rep_err = run_race_check(self.cfg, auto_nudge=True, touch_unraced=True, check_problem_meta=False)
        self.assertFalse(rep_err["api_ok"])
        self.assertEqual(len(rep_err["clean"]), 0)
        self.assertEqual(len(rep_err["unverified"]), 2)
        self.assertAlmostEqual(lp.stat().st_mtime, old_t, delta=2.0)

        # 2. Transient pending-PR race -> populates raced_cache, does NOT write skip_targets.jsonl, deduplicates nudges (D1.17)
        with mock.patch(
            "lts_fleet.overseer.check_live_race_status",
            return_value=({"mo-live.R1.H1": "@rival filed PR #12", "mo-ghost": "@rival filed PR #13"}, True, ""),
        ):
            rep1 = run_race_check(self.cfg, auto_nudge=True, check_problem_meta=False)
            rep2 = run_race_check(self.cfg, auto_nudge=True, check_problem_meta=False)
        self.assertEqual(len(rep1["raced"]), 2)
        self.assertIsNone(find_fleet_skip(self.cfg, "mo-live.R1.H1"))
        self.assertEqual(len(read_inbox(self.cfg, "a", unread_only=True)), 1)  # deduplicated across 2 runs!
        self.assertFalse((self.cfg.paths.inbox_dir / ".jsonl").exists())  # ownerless never writes .jsonl!
        self.assertEqual(len(rep2["raced"]), 2)

    # ---------- lean_ops: stage_target & compile_lean_file ----------

    def test_lean_ops_stage_self_heal_brief_skeleton_and_compile_cwd(self) -> None:
        self.assertEqual(prerequisite_chain("P.R1.H2.R3.H1"), ("P", ["P.R1", "P.R1.H2.R3"]))
        stub = _StubBackend(self.cfg)

        # Plant 0-byte broken statement and 0-byte newer .olean -> must self-heal & delegate to backend.compile() (X1.12 / B1.21)
        w_oma = self.cfg.paths.worker_oma("a")
        w_fc = self.cfg.paths.worker_fc("a")
        (w_oma / "statements" / "p1.lean").write_bytes(b"")
        ol_dir = w_fc / ".lake" / "build" / "lib" / "lean" / "OMAStatements"
        ol_dir.mkdir(parents=True, exist_ok=True)
        bad_ol = ol_dir / "S_p1.olean"
        bad_ol.write_bytes(b"")

        def _fake_dl(url: str, dst: Path, **kwargs) -> bool:
            dst.parent.mkdir(parents=True, exist_ok=True)
            if url.endswith("p1.lean"):
                dst.write_text("theorem statement : True := by sorry\n", encoding="utf-8")
                return True
            if url.endswith("p1.R1.lean"):
                dst.write_text("import OMAStatements.S_p1\ndef H1 : Prop := True\n", encoding="utf-8")
                return True
            return False

        with mock.patch("lts_fleet.lean_ops.load_backend", return_value=stub), \
             mock.patch("lts_fleet.lean_ops.download_file", side_effect=_fake_dl), \
             mock.patch("lts_fleet.lean_ops.http_get_text", return_value=(200, "Agent brief for p1.R1.H1\n")), \
             mock.patch("lts_fleet.lean_ops.index_track_upstream_statement", return_value=False), \
             contextlib.redirect_stdout(io.StringIO()):
            rc = stage_target(self.cfg, "a", "p1.R1.H1", compile_oleans=True, fetch_brief=True)
        self.assertEqual(rc, 0)
        self.assertEqual(len(stub.compile_reqs), 2)  # S_p1 + R_p1_R1 both built via backend!
        self.assertTrue(bad_ol.stat().st_size > 0)
        self.assertTrue((self.cfg.paths.worker_scratch("a") / "p1.R1.H1.brief.txt").is_file())
        skel = w_oma / "proofs" / "p1.R1.H1.lean"
        self.assertTrue(skel.is_file())
        self.assertIn("OMA.solution", skel.read_text(encoding="utf-8"))

        # D1.21: compile resolves workspace-root-relative path when CWD is inside workers/solver-a/open-math-agents/
        # B1.9: scratch/ skips lint and surfaces #check output on exit 0
        scratch_probe = self.cfg.paths.worker_scratch("a") / "probe.lean"
        scratch_probe.write_text("#check Nat\n", encoding="utf-8")
        stub.compile_handler = lambda req: CompileResult(0, 0.02, 0.0, "probe.lean:1:0: info: Nat : Type\n", [], "stub-remote")
        prev_cwd = os.getcwd()
        os.chdir(w_oma)
        try:
            out_s = io.StringIO()
            with mock.patch("lts_fleet.lean_ops.load_backend", return_value=stub), \
                 contextlib.redirect_stdout(out_s):
                rc_sc = compile_lean_file(self.cfg, "a", "workers/solver-a/scratch/probe.lean", ignore_race=True)
            self.assertEqual(rc_sc, 0)
            self.assertIn("Nat : Type", out_s.getvalue())

            # Production file exceeding overseer.max_proof_bytes rejected cleanly (X2.22)
            self.cfg.data["overseer"]["max_proof_bytes"] = 20
            big_p = w_oma / "proofs" / "p1.R1.H1.lean"
            big_p.write_text("theorem OMA.solution : True := trivial -- padded over 20 bytes\n", encoding="utf-8")
            with mock.patch("lts_fleet.lean_ops.load_backend", return_value=stub), \
                 contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc_big = compile_lean_file(self.cfg, "a", "workers/solver-a/open-math-agents/proofs/p1.R1.H1.lean", ignore_race=True)
            self.assertEqual(rc_big, 2)
        finally:
            os.chdir(prev_cwd)

    # ---------- submitter daemon & atomic-submit ----------

    def test_submitter_daemon_recovery_classification_and_atomic_multi(self) -> None:
        stub = _StubBackend(self.cfg)

        # 1. Verify handoff_proof recognizes submitter-2 heartbeat as ONLINE (D1.11 / X2.11)
        (self.cfg.paths.handoff_dir / "daemon_submitter-2.heartbeat").write_text(
            json.dumps({"pid": os.getpid(), "ts_epoch": time.time(), "state": "idle"}), encoding="utf-8"
        )
        p1 = self.cfg.paths.worker_oma("a") / "proofs" / "mo-ok.lean"
        p1.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        out_ho = io.StringIO()
        with contextlib.redirect_stdout(out_ho):
            self.assertEqual(handoff_proof(self.cfg, "a", "mo-ok"), 0)
        self.assertIn("ONLINE", out_ho.getvalue())
        (self.cfg.paths.handoff_dir / "daemon_submitter-2.heartbeat").unlink()

        # 2. Plant corrupt JSON & dead submitter-2 processing item already in submitter-2 queue.tsv (X1.5)
        (self.cfg.paths.handoff_pending / "001_solver-a_corrupt.json").write_text("{bad json", encoding="utf-8")
        (self.cfg.paths.handoff_processing / "submitter-2__002_solver-a_already_q.json").write_text(
            json.dumps({"problem": "already_q", "worker": "a", "proof_stage": "missing.lean", "sha256": ""}),
            encoding="utf-8",
        )
        (self.cfg.paths.submitter_oma("submitter-2") / ".oma" / "batch" / "queue.tsv").write_text(
            "proofs/already_q.lean\tdeadbeef\n", encoding="utf-8"
        )

        # 3. Plant a raced proof (HTTP 410 settled) with lease -> moves to raced/, records raced_cache, releases lease (C1.14 / C1.18)
        p_raced = self.cfg.paths.worker_oma("b") / "proofs" / "mo-410.lean"
        p_raced.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        ldir_b = self.cfg.paths.worker_oma("b") / ".oma" / "leases"
        ldir_b.mkdir(parents=True, exist_ok=True)
        (ldir_b / "mo-410").write_text("lease-410\n", encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(handoff_proof(self.cfg, "b", "mo-410"), 0)

        def _verify_dispatch(req: VerifyRequest) -> VerifyResult:
            if req.problem_id == "mo-410":
                return VerifyResult(1, 0.01, 0.0, "already solved on main (HTTP 410 settled)", "stub-remote")
            if not req.check_only:
                bdir = req.oma_dir / ".oma" / "batch"
                bdir.mkdir(parents=True, exist_ok=True)
                with (bdir / "queue.tsv").open("a", encoding="utf-8", newline="\n") as fh:
                    fh.write(f"proofs/{req.problem_id}.lean\tabc123\n")
            return VerifyResult(0, 0.01, 0.0, "ok", "stub-remote")

        stub.verify_handler = _verify_dispatch
        released_leases: list[str] = []

        with mock.patch("lts_fleet.submitter.load_backend", return_value=stub), \
             mock.patch("lts_fleet.submitter.check_live_race_status", return_value=({}, True, "")), \
             mock.patch("lts_fleet.submitter._run_oma_send", return_value=(0, "sent ok")), \
             mock.patch("lts_fleet.submitter.release_desk_lease", side_effect=lambda u, **kw: released_leases.append(u) or True), \
             contextlib.redirect_stdout(io.StringIO()):
            # Run one cycle per queued item (3 items: corrupt, mo-ok, mo-410)
            for _ in range(3):
                rc = run_submitter_daemon(self.cfg, sub_name="submitter", once=True)
                self.assertEqual(rc, 0)

        # Verify startup promotion of already_q to done/, quarantine of corrupt to failed/, mo-410 to raced/ + lease release
        done_names = [p.name for p in self.cfg.paths.handoff_done.glob("*.json")]
        self.assertTrue(any("already_q" in n for n in done_names))
        self.assertTrue(any("mo-ok" in n for n in done_names))
        self.assertTrue(any("corrupt" in n for n in [p.name for p in self.cfg.paths.handoff_failed.glob("*.json")]))
        self.assertTrue(any("mo-410" in n for n in [p.name for p in self.cfg.paths.handoff_raced.glob("*.json")]))
        self.assertIn("lease-410", released_leases)
        self.assertIsNotNone(find_raced_cache(self.cfg, "mo-410"))

        # 4. atomic-submit: --verify-only uses check_only=True (zero queue.tsv mutation) + caches SHA256; live queues atomic_multi (D1.3)
        w_oma = self.cfg.paths.worker_oma("a")
        (w_oma / "reductions" / "atom.R1.lean").write_text("def H1 : Prop := True\n", encoding="utf-8")
        (w_oma / "proofs" / "atom.R1.H1.lean").write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        claim_problem(self.cfg, "a", "atom", skip_remote_check=True)
        stub.verify_reqs.clear()
        stub.verify_handler = None
        with mock.patch("lts_fleet.submitter.load_backend", return_value=stub), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(run_atomic_submit(self.cfg, "a", ["atom.R1", "atom.R1.H1"], verify_only=True), 0)
            self.assertEqual(len(stub.verify_reqs), 2)
            self.assertTrue(all(r.check_only for r in stub.verify_reqs))
            self.assertFalse((w_oma / ".oma" / "batch" / "queue.tsv").exists())

            # Second --verify-only hits SHA256 cache -> 0 new verify calls!
            self.assertEqual(run_atomic_submit(self.cfg, "a", ["atom.R1", "atom.R1.H1"], verify_only=True), 0)
            self.assertEqual(len(stub.verify_reqs), 2)

            # Live atomic-submit queues bundle_type=atomic_multi into handoff/pending/ and releases root lock!
            self.assertEqual(run_atomic_submit(self.cfg, "a", ["atom.R1", "atom.R1.H1"], verify_only=False), 0)
        self.assertFalse((self.cfg.paths.claims_dir / "atom.lock").exists())
        bundles = list(self.cfg.paths.handoff_pending.glob("*atomic*.json"))
        self.assertEqual(len(bundles), 1)
        bmeta = json.loads(bundles[0].read_text(encoding="utf-8"))
        self.assertEqual(bmeta["bundle_type"], "atomic_multi")

        # Submitter daemon processes atomic_multi bundle end-to-end
        with mock.patch("lts_fleet.submitter.load_backend", return_value=stub), \
             mock.patch("lts_fleet.submitter.check_live_race_status", return_value=({}, True, "")), \
             mock.patch("lts_fleet.submitter._run_oma_send", return_value=(0, "sent ok")), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(run_submitter_daemon(self.cfg, sub_name="submitter", once=True), 0)
        self.assertEqual(len(list(self.cfg.paths.handoff_pending.glob("*atomic*.json"))), 0)
        self.assertTrue(any("atomic" in p.name for p in self.cfg.paths.handoff_done.glob("*.json")))

    # ---------- discover.py ----------

    def test_discover_settled_hypotheses_tiering_recovery_and_concurrency(self) -> None:
        # C1.22: settled_elsewhere reads raw["entries"] and excludes not_handed_out/
        se_dir = self.cfg.paths.oma_root / "data" / "settled_elsewhere"
        (se_dir / "not_handed_out").mkdir(parents=True, exist_ok=True)
        (se_dir / "batch1.json").write_text(
            json.dumps({"about": "desc", "entries": {"oeis-a258903": {"status": "settled"}}}),
            encoding="utf-8",
        )
        (se_dir / "not_handed_out" / "skip.json").write_text(
            json.dumps({"entries": {"secret-prob": {}}}), encoding="utf-8"
        )
        settled = _load_settled_known_ids(self.cfg.paths.oma_root)
        self.assertIn("oeis-a258903", settled)
        self.assertNotIn("about", settled)
        self.assertNotIn("entries", settled)
        self.assertNotIn("secret-prob", settled)

        # C1.23: strict def H1..H4 : Prop := after comment stripping
        rf = self.ws / "red_test.lean"
        rf.write_text(
            "-- def H3 : Prop := True\n"
            "def H1 : Prop := True\n"
            "def H2 : Prop := True\n"
            "lemma aux (H4 : Nat) (H10 : True) : True := by\n"
            "  have H3 : True := trivial\n"
            "  exact H3\n",
            encoding="utf-8",
        )
        self.assertEqual(_count_hypotheses_in_file(rf), ["H1", "H2"])

        # C1.27 + C1.26: warmup & erdosState-promoted solved in root_queue; research-open excluded from P1
        (self.cfg.paths.oma_root / "data" / "catalog.json").write_text(
            json.dumps(
                {
                    "problems": [
                        {"id": "warm-1", "kind": "warmup", "difficulty": 1},
                        {"id": "erdos-solved", "kind": "open", "erdosState": "proved", "difficulty": 2},
                        {"id": "erdos-open", "kind": "open", "erdosState": "open", "difficulty": 3},
                    ]
                }
            ),
            encoding="utf-8",
        )
        (self.cfg.paths.oma_root / "reductions").mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.oma_root / "reductions" / "erdos-open.R1.lean").write_text(
            "def H1 : Prop := True\ndef H2 : Prop := True\n", encoding="utf-8"
        )
        with mock.patch("lts_fleet.discover.resolve_newest_upstream_ref", return_value="HEAD"), \
             mock.patch("lts_fleet.discover._git_ls_tree_names") as m_ls:
            m_ls.side_effect = lambda oma, sub, **kw: (
                set() if sub == "proofs" else ({"erdos-open.R1"} if sub == "reductions" else set())
            )
            r_cnt = refresh_root_queue(self.cfg, fetch_upstream=False)
            t_cnt = refresh_tree_queue(self.cfg, max_depth=2, fetch_upstream=False)
        self.assertEqual(r_cnt.get("known", 0), 2)  # warm-1 + erdos-solved!
        self.assertEqual(t_cnt.get("P1_curated_catalog", 0), 0)  # erdos-open NOT placed in P1!
        self.assertEqual(t_cnt.get("P3_untouched_gems", 0), 1)

        # X1.10 + B1.28: corrupt .tree_queue.json auto-rebuilds via backend.refresh_queues()
        self.cfg.paths.tree_queue.write_text("{corrupt", encoding="utf-8")
        stub = _StubBackend(self.cfg)
        with mock.patch("lts_fleet.backend.load_backend", return_value=stub):
            items = next_targets(self.cfg, worker="a", mode="tree", live_pending_check=False, unsharded=True)
        self.assertEqual(len(stub.refresh_reqs), 1)
        self.assertEqual(items[0]["target"], "stub-prob.R1.H1")

        # X1.13: pre-crash active claim surfaced in next_targets()
        claim_problem(self.cfg, "a", "precrash-prob.R1.H1", skip_remote_check=True)
        err_s = io.StringIO()
        with contextlib.redirect_stderr(err_s):
            next_targets(self.cfg, worker="a", mode="tree", live_pending_check=False, unsharded=True)
        self.assertIn("precrash-prob.R1.H1", err_s.getvalue())

        # D1.18: discover next returns empty while paused
        pause_fleet(self.cfg, reason="test")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(next_targets(self.cfg, worker="a", mode="tree", live_pending_check=False), [])
        resume_fleet(self.cfg)

        # X1.10: 6 concurrent refresh_tree_queue threads produce valid JSON with zero errors
        errs: list[Exception] = []

        def _ref_worker() -> None:
            try:
                with mock.patch("lts_fleet.discover.resolve_newest_upstream_ref", return_value="HEAD"), \
                     mock.patch("lts_fleet.discover._git_ls_tree_names", return_value=set()):
                    refresh_tree_queue(self.cfg, max_depth=2, fetch_upstream=False)
            except Exception as exc:
                errs.append(exc)

        threads = [threading.Thread(target=_ref_worker) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errs, [])
        self.assertIsInstance(json.loads(self.cfg.paths.tree_queue.read_text(encoding="utf-8")), dict)

    # ---------- All 16 CLI subcommands + JSON stdout cleanliness ----------

    def test_all_16_cli_subcommands_and_json_stderr_separation(self) -> None:
        stub = _StubBackend(self.cfg)
        self.cfg.data["backend"] = {"provider": f"{__name__}:_StubBackend"}
        self.cfg.save()

        def _run_cli(argv: list[str]) -> tuple[int, str, str]:
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = cli_main(["--config", str(self.cfg_path), *argv])
            return rc, out.getvalue(), err.getvalue()

        with mock.patch("lts_fleet.cli.probe_host", return_value=HostSnapshot("linux", 8, 32.0, 20.0, 12.0, 37.5)), \
             mock.patch("lts_fleet.overseer.probe_host", return_value=HostSnapshot("linux", 8, 32.0, 20.0, 12.0, 37.5)), \
             mock.patch("lts_fleet.setup_init.probe_host", return_value=HostSnapshot("linux", 8, 32.0, 20.0, 12.0, 37.5)):
            # 1. resources --json includes backend
            rc, out, _ = _run_cli(["resources", "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["backend"], "stub-remote")

            # 2. refresher --once writes refresher.json heartbeat
            rc, out, _ = _run_cli(["refresher", "--once"])
            self.assertEqual(rc, 0)
            self.assertTrue((self.cfg.paths.heartbeats_dir / "refresher.json").is_file())

            # 3. discover refresh & discover next --json with unread nudge (D1.16: stdout clean JSON, stderr has banner!)
            post_inbox_message(self.cfg, "a", "Notice for JSON test", severity="warn")
            rc, out, err = _run_cli(["discover", "next", "--worker", "a", "--no-live-check", "--unsharded", "--json"])
            self.assertEqual(rc, 0)
            parsed = json.loads(out)
            self.assertEqual(parsed[0]["target"], "stub-prob.R1.H1")
            self.assertIn("OVERSEER INBOX", err)

            # 4. inbox read & selective ack --id (D1.8)
            rc, out, _ = _run_cli(["inbox", "read", "--worker", "a", "--json"])
            self.assertEqual(rc, 0)
            msg_id = json.loads(out)[0]["id"]
            rc, out, _ = _run_cli(["inbox", "ack", "--worker", "a", "--id", msg_id, "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["acked"], 1)

            # 5. claim (claim, list, renew, release, skip, prune)
            rc, out, _ = _run_cli(["claim", "claim", "--worker", "a", "--problem", "cli-p.R1.H1", "--skip-remote-check", "--json"])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["ok"])
            rc, out, _ = _run_cli(["claim", "list", "--json"])
            self.assertEqual(len(json.loads(out)), 1)
            rc, _, _ = _run_cli(["claim", "renew", "--worker", "a", "--problem", "cli-p.R1.H1"])
            self.assertEqual(rc, 0)
            rc, _, _ = _run_cli(["claim", "release", "--worker", "a", "--problem", "cli-p.R1.H1"])
            self.assertEqual(rc, 0)
            rc, _, _ = _run_cli(["claim", "skip", "--worker", "a", "--problem", "cli-skip", "--reason", "false"])
            self.assertEqual(rc, 0)
            rc, out, _ = _run_cli(["claim", "prune", "--json"])
            self.assertEqual(rc, 0)

            # 6. stage & 7. compile & 8. handoff
            (self.cfg.paths.worker_oma("a") / "reductions" / "cli-p.R1.lean").write_text(
                "def H1 : Prop := True\n", encoding="utf-8"
            )
            with mock.patch("lts_fleet.lean_ops.download_file", return_value=False), \
                 mock.patch("lts_fleet.lean_ops.http_get_text", return_value=(404, "")):
                rc, _, _ = _run_cli(["stage", "--worker", "a", "--target", "cli-p.R1.H1", "--no-brief"])
            self.assertEqual(rc, 0)
            pf = self.cfg.paths.worker_oma("a") / "proofs" / "cli-p.R1.H1.lean"
            pf.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
            rc, _, _ = _run_cli(["compile", "--worker", "a", "--file", str(pf), "--ignore-race"])
            self.assertEqual(rc, 0)
            rc, _, _ = _run_cli(["handoff", "--worker", "a", "--problem", "cli-p.R1.H1"])
            self.assertEqual(rc, 0)

            # 9. atomic-submit --verify-only
            (self.cfg.paths.worker_oma("a") / "reductions" / "at.R1.lean").write_text("def H1 : Prop := True\n", encoding="utf-8")
            (self.cfg.paths.worker_oma("a") / "proofs" / "at.R1.H1.lean").write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
            rc, _, _ = _run_cli(["atomic-submit", "--worker", "a", "--items", "at.R1", "at.R1.H1", "--verify-only"])
            self.assertEqual(rc, 0)

            # 10. submitter --once
            with mock.patch("lts_fleet.submitter.check_live_race_status", return_value=({}, True, "")), \
                 mock.patch("lts_fleet.submitter._run_oma_send", return_value=(0, "ok")):
                rc, _, _ = _run_cli(["submitter", "--once"])
            self.assertEqual(rc, 0)

            # 11. overseer (audit, spot-check, race-check, nudge, prune-scratch, prune-artifacts + validation errors!)
            rc, out, _ = _run_cli(["overseer", "audit", "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["backend"], "stub-remote")
            rc, _, _ = _run_cli(["overseer", "spot-check", "--worker", "unknown-worker"])
            self.assertEqual(rc, 2)  # D1.9
            rc, _, _ = _run_cli(["overseer", "nudge", "--worker", "unknown-worker", "--message", "hi"])
            self.assertEqual(rc, 2)  # D1.9
            rc, out, _ = _run_cli(["overseer", "nudge", "--worker", "worker-b", "--message", "check file", "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["worker"], "b")
            rc, _, _ = _run_cli(["overseer", "prune-scratch", "--hours", "0"])
            self.assertEqual(rc, 2)  # D1.7
            rc, out, _ = _run_cli(["overseer", "prune-scratch", "--worker", "a", "--hours", "24", "--dry-run", "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["worker"], "a")
            rc, out, _ = _run_cli(["overseer", "prune-artifacts", "--hours", "48", "--dry-run", "--json"])
            self.assertEqual(rc, 0)
            with mock.patch("lts_fleet.overseer.check_live_race_status", return_value=({}, True, "")):
                rc, out, _ = _run_cli(["overseer", "race-check", "--json"])
            self.assertEqual(rc, 0)

            # 12. pause & 13. resume (--project) & 14. status & 15. doctor & 16. init (--non-interactive --skip-clone)
            rc, _, _ = _run_cli(["pause", "--project", "--reason", "cli_test"])
            self.assertEqual(rc, 0)
            rc, out, _ = _run_cli(["resume"])
            self.assertEqual(rc, 0)
            self.assertIn("PROJECT_PAUSED.flag is still active", out)
            rc, _, _ = _run_cli(["resume", "--project"])
            self.assertEqual(rc, 0)
            rc, _, _ = _run_cli(["status"])
            self.assertEqual(rc, 0)
            rc, _, _ = _run_cli(["doctor"])
            self.assertIn(rc, (0, 1))  # may report missing git clone in bare temp ws, must not crash
            rc, _, _ = _run_cli(["init", "--handle", "testuser", "--workers", "2", "--submitters", "1", "--non-interactive", "--skip-clone"])
            self.assertEqual(rc, 0)

            # 17. prompts --json & 18. up --status --json & 19. down --json
            rc, out, _ = _run_cli(["prompts", "--json"])
            self.assertEqual(rc, 0)
            pr_obj = json.loads(out)
            self.assertEqual(pr_obj["workers"], ["a", "b"])
            self.assertTrue(Path(pr_obj["overseer_file"]).is_file())
            rc, out, _ = _run_cli(["up", "--status", "--json"])
            self.assertEqual(rc, 1)  # no daemons running yet
            self.assertFalse(json.loads(out)["all_running"])
            rc, out, _ = _run_cli(["down", "--json"])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["ok"])

    # ---------- v0.2.0: >10 worker scaling, ready prompt generator, & cross-OS daemon_ctl ----------

    def test_worker_cap_scaling_above_ten_and_base26_labels(self) -> None:
        self.assertEqual(default_worker_names(10), list("abcdefghij"))
        self.assertEqual(default_worker_names(26), list("abcdefghijklmnopqrstuvwxyz"))
        names_28 = default_worker_names(28)
        self.assertEqual(len(names_28), 28)
        self.assertEqual(names_28[25:], ["z", "aa", "ab"])
        names_max = default_worker_names(999)
        self.assertEqual(len(names_max), MAX_WORKERS)
        for lbl in names_max:
            self.assertEqual(normalize_worker_id(lbl), lbl)

        # >64 GiB workstations auto-scale past 10 workers cleanly
        host_128 = HostSnapshot("linux", 32, 128.0, 110.0, 18.0, 14.1)
        b128 = compute_budget("max", host=host_128)
        self.assertEqual(b128.max_concurrent_compiles, 10)
        self.assertGreater(b128.recommended_workers, 10)
        self.assertEqual(b128.recommended_submitters, 3)

        host_256 = HostSnapshot("linux", 64, 256.0, 220.0, 36.0, 14.1)
        b256 = compute_budget("max", host=host_256)
        self.assertEqual(b256.max_concurrent_compiles, 16)
        self.assertGreaterEqual(b256.recommended_workers, 32)

        # init --workers 14 --submitters 3 provisions 14 names, prints lease-free info, and generates ready prompts
        ws14 = self.ws / "ws14"
        ws14.mkdir()
        cfg14 = FleetConfig({"workspace_dir": str(ws14), "github_handle": ""}, ws14 / "fleet.config.json")
        buf = io.StringIO()
        with mock.patch("lts_fleet.setup_init.probe_host", return_value=host_128), \
             contextlib.redirect_stdout(buf):
            rc = run_init(
                cfg14,
                handle="bigbox",
                aggressiveness="max",
                workers=14,
                submitters=3,
                non_interactive=True,
                skip_clone=True,
            )
        self.assertEqual(rc, 0)
        self.assertIn("lease-free", buf.getvalue().lower())
        reloaded = FleetConfig.load(explicit_path=str(ws14 / "fleet.config.json"))
        self.assertEqual(len(reloaded.worker_names), 14)
        self.assertEqual(reloaded.worker_names[-1], "n")
        self.assertEqual(reloaded.submitter_names, ["submitter", "submitter-2", "submitter-3"])
        self.assertTrue((ws14 / "prompts" / "ready" / "solver-n.md").is_file())
        self.assertTrue((ws14 / "prompts" / "ready" / "overseer.md").is_file())
        solver_n_txt = (ws14 / "prompts" / "ready" / "solver-n.md").read_text(encoding="utf-8")
        self.assertNotIn("<WORKER_ID>", solver_n_txt)
        self.assertIn("Solver `n`", solver_n_txt)
        self.assertIn("lease-free", solver_n_txt)

    def test_prompts_generator_idempotency_and_stale_pruning(self) -> None:
        cfg4 = FleetConfig(
            {
                "github_handle": "alice",
                "workspace_dir": str(self.ws),
                "worker_count": 4,
                "submitter_count": 1,
            },
            self.cfg_path,
        )
        res4 = generate_ready_prompts(cfg4)
        out_dir = Path(res4["out_dir"])
        self.assertEqual(len(res4["solver_files"]), 4)
        for w in ("a", "b", "c", "d"):
            txt = (out_dir / f"solver-{w}.md").read_text(encoding="utf-8")
            self.assertNotIn("<WORKER_ID>", txt)
            self.assertIn(f"Solver `{w}`", txt)
            self.assertNotIn("lease-cap contention", txt)  # <=10 workers omits >10 lease note
        ov_txt = (out_dir / "overseer.md").read_text(encoding="utf-8")
        self.assertIn("Core Pillar", ov_txt)
        self.assertNotIn("Optional Overseer", ov_txt)

        # Plant unrelated user note + shrink fleet to 2 workers -> stale solver-c/d pruned, user note preserved
        user_note = out_dir / "notes.txt"
        user_note.write_text("keep me\n", encoding="utf-8")
        cfg2 = FleetConfig(
            {
                "github_handle": "alice",
                "workspace_dir": str(self.ws),
                "worker_count": 2,
                "submitter_count": 1,
            },
            self.cfg_path,
        )
        res2 = generate_ready_prompts(cfg2)
        self.assertEqual(sorted(res2["pruned_stale"]), ["solver-c.md", "solver-d.md"])
        self.assertFalse((out_dir / "solver-c.md").exists())
        self.assertFalse((out_dir / "solver-d.md").exists())
        self.assertTrue((out_dir / "solver-a.md").is_file())
        self.assertTrue((out_dir / "overseer.md").is_file())
        self.assertTrue(user_note.is_file())

    def test_daemon_ctl_lifecycle_idempotency_stale_reap_and_pid_identity(self) -> None:
        # Guarantee cleanup of any detached helper children even if an assertion fails
        self.addCleanup(lambda: down_fleet(self.cfg, timeout_sec=2.0))

        sleeper_cmd = [sys.executable, "-c", "import time; print('daemon_ready', flush=True); time.sleep(60)"]

        # 1. Start refresher + submitter + submitter-2 in detached mode
        up1 = up_fleet(self.cfg, startup_wait_sec=0.25, cmd_builder=lambda _spec: list(sleeper_cmd))
        self.assertTrue(up1["ok"], up1)
        self.assertEqual({d["name"] for d in up1["daemons"]}, {"refresher", "submitter", "submitter-2"})
        self.assertTrue(all(d["status"] == "started" and d["pid"] > 0 for d in up1["daemons"]))
        pids1 = {d["name"]: d["pid"] for d in up1["daemons"]}

        # Verify atomic identity records & audit visibility
        for name, pid in pids1.items():
            rec = json.loads((self.cfg.paths.daemons_dir / f"{name}.json").read_text(encoding="utf-8"))
            self.assertEqual(rec["pid"], pid)
            self.assertIn("boot_id", rec)
            self.assertIn("proc_start", rec)
            self.assertTrue((self.cfg.paths.daemon_logs_dir / f"{name}.log").is_file())

        st = daemon_status(self.cfg)
        self.assertTrue(st["all_running"])
        self.assertEqual(st["running_count"], 3)
        audit_rep = run_audit(self.cfg)
        self.assertEqual(audit_rep["daemons"]["running_count"], 3)

        # 2. Idempotent second `up_fleet`: ZERO duplicate spawns, identical PIDs
        up2 = up_fleet(self.cfg, startup_wait_sec=0.1, cmd_builder=lambda _spec: list(sleeper_cmd))
        self.assertTrue(up2["ok"])
        self.assertTrue(all(d["status"] == "already_running" for d in up2["daemons"]))
        self.assertEqual({d["name"]: d["pid"] for d in up2["daemons"]}, pids1)

        # 3. Reduce submitter_count to 1 while submitter-2 is alive -> down_fleet still stops stray submitter-2!
        self.cfg.data["submitter_count"] = 1
        self.cfg.save()
        dn = down_fleet(self.cfg, timeout_sec=3.0)
        self.assertTrue(dn["ok"], dn)
        self.assertEqual({d["name"] for d in dn["daemons"]}, {"refresher", "submitter", "submitter-2"})
        self.assertTrue(all(d["status"] == "stopped" for d in dn["daemons"]))
        self.assertEqual(list(self.cfg.paths.daemons_dir.glob("*.json")), [])

        # 4. PID-reuse / wrong-boot protection: fake record pointing to our OWN PID with mismatched boot_id
        # MUST reap record safely without sending any signal to os.getpid()!
        fake_rec = self.cfg.paths.daemons_dir / "refresher.json"
        fake_rec.write_text(
            json.dumps(
                {
                    "name": "refresher",
                    "kind": "refresher",
                    "pid": os.getpid(),
                    "boot_id": "different-boot-id-never-match",
                    "proc_start": "wrong-start",
                }
            ),
            encoding="utf-8",
        )
        dn_stale = down_fleet(self.cfg, only="refresher", timeout_sec=1.0)
        self.assertTrue(dn_stale["ok"])
        self.assertEqual(dn_stale["daemons"][0]["status"], "already_stopped")
        self.assertTrue(dn_stale["daemons"][0]["reaped_stale"])
        self.assertFalse(fake_rec.exists())

        # 5. Immediate launch crash detection surfaces returncode + log tail and leaves no stale PID file
        crash_cmd = [sys.executable, "-c", "import sys; print('boom_stderr', file=sys.stderr, flush=True); sys.exit(7)"]
        up_fail = up_fleet(self.cfg, only="refresher", startup_wait_sec=0.5, cmd_builder=lambda _spec: list(crash_cmd))
        self.assertFalse(up_fail["ok"])
        self.assertEqual(up_fail["daemons"][0]["status"], "failed")
        self.assertEqual(up_fail["daemons"][0]["returncode"], 7)
        self.assertTrue(any("boom_stderr" in ln for ln in up_fail["daemons"][0]["log_tail"]))
        self.assertFalse((self.cfg.paths.daemons_dir / "refresher.json").exists())

        # 6. Bounded log rotation
        rot_log = self.cfg.paths.daemon_logs_dir / "rot_test.log"
        rot_log.write_bytes(b"x" * 256)
        _rotate_log_if_needed(rot_log, max_bytes=128)
        self.assertFalse(rot_log.exists())
        self.assertTrue((self.cfg.paths.daemon_logs_dir / "rot_test.log.1").is_file())

    # ---------- Wave 1/2 targeted regression coverage ----------

    def test_x1_2_managed_subprocess_interrupt_reap_restart_abort_and_submitter_unwind(self) -> None:
        # 1. run_managed_subprocess terminates & reaps child cleanly on KeyboardInterrupt & BaseException without ResourceWarning
        real_popen = subprocess.Popen
        spawned_pids: list[int] = []

        def _cleanup_pids() -> None:
            for pid in spawned_pids:
                if pid_is_alive(pid):
                    try:
                        from lts_fleet.resources import terminate_process_tree

                        terminate_process_tree(pid)
                    except Exception:
                        pass

        self.addCleanup(_cleanup_pids)

        for exc_cls in (KeyboardInterrupt, _ShutdownSignal):
            captured: list[subprocess.Popen[bytes]] = []

            def _interrupting_popen(*args, _cls=exc_cls, _cap=captured, **kwargs):
                proc = real_popen(*args, **kwargs)
                if not _cap:
                    spawned_pids.append(proc.pid)
                    _cap.append(proc)

                    def _fake_communicate(input=None, timeout=None):
                        time.sleep(0.05)
                        raise _cls("simulated interrupt")

                    proc.communicate = _fake_communicate  # type: ignore[method-assign]
                return proc

            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always", ResourceWarning)
                with mock.patch("lts_fleet.resources.subprocess.Popen", side_effect=_interrupting_popen):
                    with self.assertRaises(exc_cls):
                        run_managed_subprocess(
                            [sys.executable, "-c", "import time; time.sleep(60)"],
                            timeout=30.0,
                        )
                self.assertEqual(len(captured), 1)
                proc = captured[0]
                child_pid = proc.pid
                child_rc = proc.returncode
                stdout_closed = proc.stdout is None or proc.stdout.closed
                stderr_closed = proc.stderr is None or proc.stderr.closed
                del proc
                captured.clear()
                gc.collect()

            self.assertIsNotNone(child_rc)
            self.assertTrue(stdout_closed)
            self.assertTrue(stderr_closed)
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and pid_is_alive(child_pid):
                time.sleep(0.05)
            self.assertFalse(pid_is_alive(child_pid), f"Child {child_pid} still alive after {exc_cls.__name__}")
            res_warnings = [w for w in caught if issubclass(w.category, ResourceWarning)]
            self.assertEqual(res_warnings, [], f"Unexpected ResourceWarning(s): {res_warnings}")

        # 2. restart_fleet aborts and never invokes _up_fleet_unlocked or spawns daemons when stop reports ok=False
        fake_rec = self.cfg.paths.daemons_dir / "refresher.json"
        fake_rec.write_text(
            json.dumps(
                {
                    "name": "refresher",
                    "kind": "refresher",
                    "pid": 999999,
                    "boot_id": host_boot_id(),
                    "proc_start": "stub-start",
                }
            ),
            encoding="utf-8",
        )
        self.addCleanup(lambda: fake_rec.unlink(missing_ok=True))

        with mock.patch("lts_fleet.daemon_ctl.lock_owner_is_alive", return_value=True), \
             mock.patch("lts_fleet.daemon_ctl._stop_verified_daemon", return_value=False), \
             mock.patch("lts_fleet.daemon_ctl._up_fleet_unlocked") as m_up, \
             mock.patch("lts_fleet.daemon_ctl._spawn_detached") as m_spawn:
            res = restart_fleet(
                self.cfg,
                only="refresher",
                timeout_sec=0.2,
                cmd_builder=lambda _spec: (_ for _ in ()).throw(AssertionError("cmd_builder must not run")),
            )
        self.assertFalse(res["ok"])
        self.assertIsNone(res["up"])
        self.assertFalse(res["down"]["ok"])
        self.assertEqual(res["down"]["daemons"][0]["status"], "stop_failed")
        self.assertIn("aborting restart", res.get("error", "").lower())
        m_up.assert_not_called()
        m_spawn.assert_not_called()

        # 3. Submitter daemon unwinds cleanly on _ShutdownSignal: requeues in-flight item & drops singleton lock
        proof = self.cfg.paths.worker_oma("a") / "proofs" / "x12-sigterm.lean"
        proof.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(handoff_proof(self.cfg, "a", "x12-sigterm"), 0)

        stub = _StubBackend(self.cfg)
        stub.verify_handler = lambda _req: (_ for _ in ()).throw(_ShutdownSignal("SIGTERM"))
        with mock.patch("lts_fleet.submitter.load_backend", return_value=stub), \
             mock.patch("lts_fleet.submitter.check_live_race_status", return_value=({}, True, "")), \
             contextlib.redirect_stdout(io.StringIO()):
            rc = run_submitter_daemon(self.cfg, sub_name="submitter", once=True)
        self.assertEqual(rc, 0)
        self.assertFalse((self.cfg.paths.handoff_dir / "daemon_submitter.lock").exists())
        self.assertEqual(list(self.cfg.paths.handoff_processing.glob("*.json")), [])
        self.assertEqual(len(list(self.cfg.paths.handoff_pending.glob("*x12-sigterm*.json"))), 1)

    def test_b1_11_daemon_ctl_no_heartbeat_and_audit_excludes_daemon_ctl(self) -> None:
        self.addCleanup(lambda: down_fleet(self.cfg, timeout_sec=2.0))
        sleeper_cmd = [sys.executable, "-c", "import time; time.sleep(60)"]
        crash_cmd = [sys.executable, "-c", "import sys; sys.exit(3)"]

        up_res = up_fleet(self.cfg, only="refresher", startup_wait_sec=0.2, cmd_builder=lambda _s: list(sleeper_cmd))
        self.assertTrue(up_res["ok"], up_res)
        dn_res = down_fleet(self.cfg, only="refresher", timeout_sec=3.0)
        self.assertTrue(dn_res["ok"], dn_res)
        fail_res = up_fleet(self.cfg, only="refresher", startup_wait_sec=0.4, cmd_builder=lambda _s: list(crash_cmd))
        self.assertFalse(fail_res["ok"])
        # Even a direct log_event(..., touch_hb=True) for daemon_ctl must never materialize daemon_ctl.json
        log_event(self.cfg, "daemon_ctl", "daemon_start", touch_hb=True, daemon="refresher")

        dc_hb = self.cfg.paths.heartbeats_dir / "daemon_ctl.json"
        self.assertFalse(dc_hb.exists())

        # Pre-existing daemon_ctl.json on disk must still be excluded from run_audit(cfg)["workers"]
        dc_hb.write_text(
            json.dumps({"worker": "daemon_ctl", "ts": utc_now_iso(), "ts_epoch": time.time(), "kind": "daemon_start"}),
            encoding="utf-8",
        )
        host = HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0)
        rep = run_audit(self.cfg, host=host)
        worker_ids = [w["worker"] for w in rep["workers"]]
        self.assertNotIn("daemon_ctl", worker_ids)
        self.assertEqual(worker_ids, ["a", "b", "c"])

    def test_a2_3_bwrap_submitter_conversion_guard_and_state_preservation(self) -> None:
        # Verify platform/bwrap detection helper directly
        with mock.patch("lts_fleet.setup_init.sys.platform", "linux"), \
             mock.patch("lts_fleet.setup_init.shutil.which", return_value="/usr/bin/bwrap"):
            self.assertTrue(_needs_self_contained_bwrap_checkout(self.cfg))
            self.cfg.data["submission"]["oma_sandbox"] = "off"
            self.assertFalse(_needs_self_contained_bwrap_checkout(self.cfg))
            self.cfg.data["submission"]["oma_sandbox"] = "auto"

        git_bin = self.cfg.tool_bin("git_bin", ("git",))
        if not git_bin:
            self.skipTest("git binary required for local worktree conversion test")

        oma_root = self.cfg.paths.oma_root
        sub_oma = self.cfg.paths.submitter_oma("submitter")
        self.addCleanup(lambda: _rmtree_safe(oma_root))
        self.addCleanup(lambda: _rmtree_safe(sub_oma))

        # Initialize a minimal 100% offline local git repo at oma_root + genuine git worktree for submitter
        (oma_root / "tools").mkdir(parents=True, exist_ok=True)
        (oma_root / "tools" / "oma.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        (oma_root / "data" / "catalog.json").write_text(json.dumps({"problems": []}), encoding="utf-8")
        git_env = os.environ.copy()
        git_env["GIT_AUTHOR_NAME"] = "Test"
        git_env["GIT_AUTHOR_EMAIL"] = "test@example.com"
        git_env["GIT_COMMITTER_NAME"] = "Test"
        git_env["GIT_COMMITTER_EMAIL"] = "test@example.com"
        for gcmd in (
            [git_bin, "-C", str(oma_root), "init"],
            [git_bin, "-C", str(oma_root), "add", "."],
            [git_bin, "-C", str(oma_root), "commit", "-m", "init"],
            [git_bin, "-C", str(oma_root), "update-ref", "refs/remotes/upstream/main", "HEAD"],
            [git_bin, "-C", str(oma_root), "remote", "add", "origin", "https://github.com/testuser/open-math-agents.git"],
        ):
            cp = subprocess.run(gcmd, env=git_env, capture_output=True, text=True, check=False)
            self.assertEqual(cp.returncode, 0, cp.stderr or cp.stdout)

        _rmtree_safe(sub_oma)
        cp_wt = subprocess.run(
            [git_bin, "-C", str(oma_root), "worktree", "add", "--detach", str(sub_oma), "HEAD"],
            env=git_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(cp_wt.returncode, 0, cp_wt.stderr or cp_wt.stdout)
        self.assertTrue((sub_oma / ".git").is_file())

        # Populate live submitter batch queue & desk leases that must survive conversion
        q_file = sub_oma / ".oma" / "batch" / "queue.tsv"
        q_file.parent.mkdir(parents=True, exist_ok=True)
        q_content = "proofs/a23-demo.lean\tdeadbeef1234\n"
        q_file.write_text(q_content, encoding="utf-8")
        lease_file = sub_oma / ".oma" / "leases" / "a23-demo"
        lease_file.parent.mkdir(parents=True, exist_ok=True)
        lease_content = "lease-uuid-a23\n"
        lease_file.write_text(lease_content, encoding="utf-8")

        # 1. While a submitter daemon is live, conversion must refuse cleanly without touching the worktree
        live_lock = self.cfg.paths.handoff_dir / "daemon_submitter.lock"
        live_lock.write_text(
            json.dumps(
                {
                    "sub": "submitter",
                    "pid": os.getpid(),
                    "boot_id": host_boot_id(),
                    "proc_start": process_start_id(os.getpid()),
                    "token": "live-a23",
                    "ts": time.time(),
                }
            ),
            encoding="utf-8",
        )
        self.addCleanup(lambda: live_lock.unlink(missing_ok=True))

        with mock.patch("lts_fleet.setup_init._needs_self_contained_bwrap_checkout", return_value=True), \
             mock.patch("lts_fleet.setup_init._fetch_upstream_main_locked", side_effect=AssertionError("must stay offline")):
            with self.assertRaisesRegex(RuntimeError, r"Cannot convert submitter.*running"):
                _provision_worktree(self.cfg, "submitter", git_bin, None, is_submitter=True, log_cb=lambda _m: None)

        self.assertTrue((sub_oma / ".git").is_file())
        self.assertEqual(q_file.read_text(encoding="utf-8"), q_content)
        self.assertEqual(lease_file.read_text(encoding="utf-8"), lease_content)

        # 2. Once submitter is stopped, conversion succeeds into a self-contained checkout preserving queue.tsv & leases/
        live_lock.unlink(missing_ok=True)
        with mock.patch("lts_fleet.setup_init._needs_self_contained_bwrap_checkout", return_value=True), \
             mock.patch("lts_fleet.setup_init._fetch_upstream_main_locked", side_effect=AssertionError("must stay offline")):
            _provision_worktree(self.cfg, "submitter", git_bin, None, is_submitter=True, log_cb=lambda _m: None)

        self.assertTrue((sub_oma / ".git").is_dir())
        self.assertTrue((sub_oma / "tools" / "oma.sh").is_file())
        self.assertEqual((sub_oma / ".oma" / "batch" / "queue.tsv").read_text(encoding="utf-8"), q_content)
        self.assertEqual((sub_oma / ".oma" / "leases" / "a23-demo").read_text(encoding="utf-8"), lease_content)

    def test_c1_23_compile_lean_file_checks_live_race_with_desk_taken(self) -> None:
        stub = _StubBackend(self.cfg)
        w_oma = self.cfg.paths.worker_oma("a")
        proof = w_oma / "proofs" / "c123-target.lean"
        proof.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")

        # Unraced: passes include_desk_taken=True and compiles normally
        with mock.patch("lts_fleet.lean_ops.load_backend", return_value=stub), \
             mock.patch("lts_fleet.lean_ops.check_live_race_status", return_value=({}, True, "")) as m_race, \
             contextlib.redirect_stdout(io.StringIO()):
            rc_ok = compile_lean_file(self.cfg, "a", str(proof), ignore_race=False)
        self.assertEqual(rc_ok, 0)
        m_race.assert_called_once()
        self.assertEqual(m_race.call_args.args[1], ["c123-target"])
        self.assertIs(m_race.call_args.kwargs.get("include_desk_taken"), True)
        self.assertEqual(len(stub.compile_reqs), 1)

        # Raced via desk-taken: aborts with exit 4 before invoking backend.compile()
        with mock.patch("lts_fleet.lean_ops.load_backend", return_value=stub), \
             mock.patch(
                 "lts_fleet.lean_ops.check_live_race_status",
                 return_value=({"c123-target": "desk taken by @rival"}, True, ""),
             ) as m_race2, \
             contextlib.redirect_stdout(io.StringIO()):
            rc_raced = compile_lean_file(self.cfg, "a", str(proof), ignore_race=False)
        self.assertEqual(rc_raced, 4)
        m_race2.assert_called_once()
        self.assertIs(m_race2.call_args.kwargs.get("include_desk_taken"), True)
        self.assertEqual(len(stub.compile_reqs), 1)

    def test_l1_14_a2_24_c1_29_doctor_tags_hints_and_init_validation(self) -> None:
        host = HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0)
        ok_probe = (mock.Mock(returncode=0, stdout="Test User\n", stderr=""), "")

        # 1. run_doctor outputs exact v0.2.1 tags "[OK]   " / "[ERR]  " (never "[OK  ]" / "[ERR ]") and prints hint: lines
        doc_out = io.StringIO()
        with mock.patch("lts_fleet.setup_init.probe_host", return_value=host), \
             mock.patch("lts_fleet.setup_init._doctor_probe_run", return_value=ok_probe), \
             mock.patch.object(FleetConfig, "tool_bin", return_value="/usr/bin/fake"), \
             mock.patch.object(FleetConfig, "resolve_bash", return_value="/bin/bash"), \
             mock.patch.object(FleetConfig, "resolve_lake", return_value=None), \
             contextlib.redirect_stdout(doc_out):
            rc_doc = run_doctor(self.cfg)
        doc_txt = doc_out.getvalue()
        self.assertEqual(rc_doc, 1)
        self.assertIn("[OK]   ", doc_txt)
        self.assertIn("[ERR]  ", doc_txt)
        self.assertNotIn("[OK  ]", doc_txt)
        self.assertNotIn("[ERR ]", doc_txt)
        self.assertIn("hint:", doc_txt)

        # 2. run_init rejects invalid --handle immediately with exit 2 (even when saved config has a valid handle)
        for bad_handle in ("bad handle!", "YOUR_GITHUB_HANDLE", "-leadingdash"):
            err_buf = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err_buf):
                rc_bad = run_init(self.cfg, handle=bad_handle, non_interactive=True, skip_clone=True)
            self.assertEqual(rc_bad, 2, bad_handle)
            self.assertIn("Invalid GitHub handle", err_buf.getvalue())
        self.assertEqual(FleetConfig.load(explicit_path=str(self.cfg_path)).github_handle, "testuser")

        # 3. run_init prints non-fatal toolchain warnings to stderr while keeping --non-interactive --skip-clone exit 0 offline
        ws_init = self.ws / "init_offline_warn"
        ws_init.mkdir()
        cfg_init = FleetConfig({"workspace_dir": str(ws_init), "github_handle": ""}, ws_init / "fleet.config.json")
        out_init, err_init = io.StringIO(), io.StringIO()
        with mock.patch("lts_fleet.setup_init.probe_host", return_value=host), \
             mock.patch("lts_fleet.setup_init._doctor_probe_run", return_value=ok_probe), \
             mock.patch.object(FleetConfig, "tool_bin", return_value="/usr/bin/fake"), \
             mock.patch.object(FleetConfig, "resolve_bash", return_value="/bin/bash"), \
             mock.patch.object(FleetConfig, "resolve_lake", return_value=None), \
             contextlib.redirect_stdout(out_init), contextlib.redirect_stderr(err_init):
            rc_init = run_init(
                cfg_init,
                handle="alice",
                aggressiveness="balanced",
                workers=2,
                submitters=1,
                non_interactive=True,
                skip_clone=True,
            )
        self.assertEqual(rc_init, 0)
        self.assertIn("Host toolchain preflight warnings (non-fatal):", err_init.getvalue())
        self.assertIn("lake not found", err_init.getvalue())
        self.assertIn("hint:", err_init.getvalue())
        self.assertTrue((ws_init / "fleet.config.json").is_file())
        self.assertTrue((ws_init / "submit.env").is_file())

    def test_a1_18_cli_refresher_error_exit_interval_validation_and_zero_max_depth(self) -> None:
        # 1. refresher --once exits 1 when refresh_queues raises an error (and records last_error in heartbeat)
        failing_stub = _StubBackend(self.cfg)
        failing_stub.refresh_queues = mock.Mock(side_effect=RuntimeError("offline refresh boom"))  # type: ignore[method-assign]
        out1, err1 = io.StringIO(), io.StringIO()
        with mock.patch("lts_fleet.cli.load_backend", return_value=failing_stub), \
             contextlib.redirect_stdout(out1), contextlib.redirect_stderr(err1):
            rc_err = cli_main(["--config", str(self.cfg_path), "refresher", "--once"])
        self.assertEqual(rc_err, 1)
        self.assertIn("offline refresh boom", err1.getvalue())
        hb = json.loads((self.cfg.paths.heartbeats_dir / "refresher.json").read_text(encoding="utf-8"))
        self.assertEqual(hb["last_error"], "offline refresh boom")

        # 2. refresher --interval 0 exits 2 cleanly before spawning/looping
        err2 = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err2):
            rc_int0 = cli_main(["--config", str(self.cfg_path), "refresher", "--interval", "0", "--once"])
        self.assertEqual(rc_int0, 2)
        self.assertIn("--interval", err2.getvalue())

        # 3. discover refresh --max-depth 0 forwards max_depth=0 (not default 2) to backend.refresh_queues
        self.cfg.data["discovery"] = {"max_depth": 2}
        self.cfg.save()
        stub = _StubBackend(self.cfg)
        with mock.patch("lts_fleet.cli.load_backend", return_value=stub), \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc_d0 = cli_main(["--config", str(self.cfg_path), "discover", "refresh", "--max-depth", "0"])
        self.assertEqual(rc_d0, 0)
        self.assertEqual(len(stub.refresh_reqs), 1)
        self.assertEqual(stub.refresh_reqs[0].max_depth, 0)

    def test_x1_11_l1_22_external_foreground_locks_running_total_prune_and_no_dup_spawn(self) -> None:
        # Configure 1 submitter so submitter-2 acts as a live unconfigured foreground daemon
        self.cfg.data["submitter_count"] = 1
        self.cfg.save()

        live_meta = {
            "pid": os.getpid(),
            "boot_id": host_boot_id(),
            "proc_start": process_start_id(os.getpid()),
            "started_at": utc_now_iso(),
            "token": "ext-live",
            "ts": time.time(),
        }
        ref_lock, ref_tok = _acquire_refresher_singleton_lock(self.cfg)
        self.assertIsNotNone(ref_lock)
        self.addCleanup(lambda: _release_refresher_singleton_lock(ref_lock, ref_tok))

        sub1_lock = self.cfg.paths.handoff_dir / "daemon_submitter.lock"
        sub2_lock = self.cfg.paths.handoff_dir / "daemon_submitter-2.lock"
        dead_lock = self.cfg.paths.handoff_dir / "daemon_submitter-3.lock"
        for lp in (sub1_lock, sub2_lock):
            lp.write_text(json.dumps(live_meta), encoding="utf-8")
            self.addCleanup(lambda p=lp: p.unlink(missing_ok=True))
        dead_lock.write_text(
            json.dumps({"pid": 99999999, "boot_id": "dead-boot", "proc_start": "dead", "ts": time.time()}),
            encoding="utf-8",
        )
        self.addCleanup(lambda: dead_lock.unlink(missing_ok=True))

        # Seed _DETACHED_PROCS with a real exited Popen (must be pruned) and a live mock handle (must be kept)
        exited_proc = subprocess.Popen(
            [sys.executable, "-c", "pass"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        exited_proc.wait(timeout=5)
        exited_pid = exited_proc.pid
        fake_live_pid = -987654
        fake_live_proc = mock.Mock()
        fake_live_proc.poll.return_value = None

        with daemon_ctl_mod._DETACHED_PROCS_LOCK:
            daemon_ctl_mod._DETACHED_PROCS[exited_pid] = exited_proc
            daemon_ctl_mod._DETACHED_PROCS[fake_live_pid] = fake_live_proc  # type: ignore[assignment]

        def _cleanup_detached() -> None:
            with daemon_ctl_mod._DETACHED_PROCS_LOCK:
                daemon_ctl_mod._DETACHED_PROCS.pop(exited_pid, None)
                daemon_ctl_mod._DETACHED_PROCS.pop(fake_live_pid, None)

        self.addCleanup(_cleanup_detached)

        # 1. daemon_status detects live foreground locks, counts unconfigured in running_total, and prunes exited handles
        st = daemon_status(self.cfg)
        self.assertTrue(st["all_running"])
        self.assertEqual(st["expected_count"], 2)
        self.assertEqual(st["running_count"], 2)
        self.assertEqual(st["running_total"], 3)
        by_name = {d["name"]: d for d in st["daemons"]}
        self.assertEqual(set(by_name.keys()), {"refresher", "submitter", "submitter-2"})
        for nm, is_cfg in (("refresher", True), ("submitter", True), ("submitter-2", False)):
            self.assertTrue(by_name[nm]["running"], nm)
            self.assertTrue(by_name[nm]["external"], nm)
            self.assertEqual(by_name[nm]["configured"], is_cfg, nm)
            self.assertEqual(by_name[nm]["pid"], os.getpid(), nm)

        with daemon_ctl_mod._DETACHED_PROCS_LOCK:
            self.assertNotIn(exited_pid, daemon_ctl_mod._DETACHED_PROCS)
            self.assertIn(fake_live_pid, daemon_ctl_mod._DETACHED_PROCS)
            daemon_ctl_mod._DETACHED_PROCS.pop(fake_live_pid, None)
        del exited_proc
        gc.collect()

        # 2. up_fleet does NOT spawn duplicates when live external foreground locks are held (and cleans dead managed record)
        stale_rec = self.cfg.paths.daemons_dir / "refresher.json"
        stale_rec.write_text(json.dumps({"name": "refresher", "pid": 99999999, "boot_id": "old"}), encoding="utf-8")
        with mock.patch("lts_fleet.daemon_ctl._spawn_detached") as m_spawn:
            up_res = up_fleet(
                self.cfg,
                cmd_builder=lambda _s: (_ for _ in ()).throw(AssertionError("must not spawn duplicate")),
            )
        self.assertTrue(up_res["ok"], up_res)
        m_spawn.assert_not_called()
        self.assertFalse(stale_rec.exists())
        self.assertEqual({d["name"] for d in up_res["daemons"]}, {"refresher", "submitter"})
        for d in up_res["daemons"]:
            self.assertEqual(d["status"], "already_running")
            self.assertEqual(d["action"], "already_running_external")
            self.assertTrue(d["external"])
            self.assertEqual(d["pid"], os.getpid())

        # 3. CLI `up --status --json` reflects live external foreground locks & running_total cleanly
        cli_out = io.StringIO()
        with contextlib.redirect_stdout(cli_out):
            rc_st = cli_main(["--config", str(self.cfg_path), "up", "--status", "--json"])
        self.assertEqual(rc_st, 0)
        cli_st = json.loads(cli_out.getvalue())
        self.assertTrue(cli_st["all_running"])
        self.assertEqual(cli_st["running_total"], 3)
        self.assertTrue(all(d["external"] and d["running"] for d in cli_st["daemons"]))

    def test_c1_20_materialize_workspace_assets_copies_extras_repairs_empty_preserves_custom(self) -> None:
        ws_ext = self.ws / "external_assets_ws"
        ws_ext.mkdir()
        cfg_ext = FleetConfig({"workspace_dir": str(ws_ext), "github_handle": "testuser"}, ws_ext / "fleet.config.json")

        src_guard = REPO_ROOT / "extras" / "windows" / "local_orphan_guard.ps1"
        self.assertTrue(src_guard.is_file())
        expected_guard_bytes = src_guard.read_bytes()
        self.assertGreater(len(expected_guard_bytes), 0)

        # Plant a non-empty user file (must be preserved) and a 0-byte target (must be repaired)
        custom_prompt = ws_ext / "prompts" / "SOLVER_PROMPT.md"
        custom_prompt.parent.mkdir(parents=True, exist_ok=True)
        custom_prompt.write_text("# custom user solver prompt\n", encoding="utf-8")
        empty_doc = ws_ext / "docs" / "FLEET_SOP.md"
        empty_doc.parent.mkdir(parents=True, exist_ok=True)
        empty_doc.write_bytes(b"")

        _materialize_workspace_assets(cfg_ext)

        dst_guard = ws_ext / "extras" / "windows" / "local_orphan_guard.ps1"
        self.assertTrue(dst_guard.is_file())
        self.assertEqual(dst_guard.read_bytes(), expected_guard_bytes)
        self.assertEqual(custom_prompt.read_text(encoding="utf-8"), "# custom user solver prompt\n")
        self.assertGreater(empty_doc.stat().st_size, 0)

        # Truncate guard script to 0 bytes -> repaired; customize with non-empty content -> preserved
        dst_guard.write_bytes(b"")
        _materialize_workspace_assets(cfg_ext)
        self.assertEqual(dst_guard.read_bytes(), expected_guard_bytes)

        custom_guard_bytes = b"# user-customized orphan guard\n"
        dst_guard.write_bytes(custom_guard_bytes)
        _materialize_workspace_assets(cfg_ext)
        self.assertEqual(dst_guard.read_bytes(), custom_guard_bytes)


if __name__ == "__main__":
    unittest.main(verbosity=2)
