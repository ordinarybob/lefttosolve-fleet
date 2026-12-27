"""Comprehensive offline orchestration, hygiene, MCP, harness, and CLI test suite."""
from __future__ import annotations

import contextlib
import gc
import http.client
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # Python 3.10
    tomllib = None  # type: ignore[assignment]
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
from lts_fleet.claims import (
    block_external,
    claim_problem,
    find_fleet_skip,
    find_raced_cache,
    list_active_locks,
    set_worker_cooldown,
    unblock_external,
)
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
    expected_daemons,
    restart_fleet,
    up_fleet,
)
from lts_fleet.discover import (
    _active_shard_workers,
    _count_hypotheses_in_file,
    _load_settled_known_ids,
    compute_transitively_closed_nodes,
    next_targets,
    refresh_queues_coordinated,
    refresh_root_queue,
    refresh_tree_queue,
    score_hypothesis_tractability,
)
from lts_fleet.events import log_event, post_inbox_message, read_bus_events, read_inbox, utc_now_iso
from lts_fleet.harnesses import (
    build_worker_launch_bundle,
    detect_installed_harnesses,
    pool_runtime_status,
    register_harness_mcp,
    start_pool_workers,
)
from lts_fleet.http_util import (
    download_file,
    filter_alive_pending_prs,
    http_get_text,
    is_pr_ci_dead,
    probe_raw_file_exists,
    query_desk_taken,
    query_frontier,
    query_pending_earliest_status,
    release_desk_lease,
    sync_github_fork_upstream,
)
from lts_fleet.hygiene import (
    _acquire_hygiene_singleton_lock,
    _release_hygiene_singleton_lock,
    check_external_blocker_recovery,
    read_hygiene_snapshot,
    run_hygiene_tick,
    sweep_worker_orphans,
)
from lts_fleet.lean_ops import compile_lean_file, prerequisite_chain, stage_target
from lts_fleet.mcp_server import FleetMcpDispatcher, FleetMcpHttpServer, run_mcp_stdio
from lts_fleet.overseer import (
    ack_step_back,
    compute_verified_solves_per_hour,
    pause_fleet,
    resume_fleet,
    run_audit,
    run_race_check,
    validate_config,
)
from lts_fleet.rescue import create_rescue_bundle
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
from lts_fleet.submitter import (
    VERIFY_CACHE_TTL_SEC,
    _ShutdownSignal,
    _acquire_atomic_fifo_ticket,
    _cleanup_dead_batch_locks,
    _is_transient_verify_error,
    _load_verify_cache_entry,
    _release_atomic_fifo_ticket,
    _verify_with_inplace_retries,
    handoff_proof,
    run_atomic_submit,
    run_submitter_daemon,
)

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
                "schema_version": 2,
                "github_handle": "testuser",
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
                "submission": {"submitters": 2},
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
        # Legacy v1 top-level keys are explicitly rejected in schema_version 2
        with self.assertRaises(ValueError):
            FleetConfig({"worker_count": 4}, self.cfg_path)
        with self.assertRaises(ValueError):
            FleetConfig({"submitter_count": 2}, self.cfg_path)

        c = FleetConfig(
            {
                "schema_version": 2,
                "pools": [{"name": "default", "harness": "antigravity", "workers": 6}],
                "submission": {"submitters": 2},
                "github_handle": "YOUR_GITHUB_HANDLE",
            },
            self.cfg_path,
        )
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

        # Corrupt fleet.config.json handled gracefully without traceback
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

        # Doctor fails on invalid backend.provider and reports stale locks
        self.cfg.data["backend"] = {"provider": "bad.mod:Missing"}
        doc_out = io.StringIO()
        with mock.patch("lts_fleet.setup_init.probe_host", return_value=HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0)), \
             contextlib.redirect_stdout(doc_out):
            rc_doc = run_doctor(self.cfg)
        self.assertEqual(rc_doc, 1)
        self.assertIn("failed to load", doc_out.getvalue())

    # ---------- HTTP util & overseer race-check ----------

    def test_http_util_utf8_chunking_backoff_taken_and_lease_release(self) -> None:
        # Strict UTF-8 decoding (preserves ℝ without cp1252 crash)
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

        # download_file rejects empty body and writes atomically on non-empty body
        dst = self.ws / "dl.lean"
        with mock.patch("lts_fleet.http_util.http_get_text", return_value=(200, "   ")):
            self.assertFalse(download_file("https://example.invalid/empty", dst, cfg=self.cfg))
            self.assertFalse(dst.exists())
        with mock.patch("lts_fleet.http_util.http_get_text", return_value=(200, "theorem t : True := trivial\n")):
            self.assertTrue(download_file("https://example.invalid/ok", dst, cfg=self.cfg))
            self.assertTrue(dst.is_file())

        # Literal commas, 5800-char URL budget chunking, omits invalid YOUR_GITHUB_HANDLE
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

        # HTTP 429 Retry-After aborts remaining chunks and sets shared backoff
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

        # query_desk_taken parses taken states & ignores own handle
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

        # release_desk_lease strict response validation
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
        # Plant an ownerless lock too
        (self.cfg.paths.claims_dir / "mo-ghost.lock").write_text(json.dumps({"problem": "mo-ghost"}), encoding="utf-8")

        # 1. API failure -> unverified (NEVER clean), refuses --touch-unraced
        lp = self.cfg.paths.claims_dir / "mo-live.R1.H1.lock"
        old_t = time.time() - 600
        os.utime(lp, (old_t, old_t))
        with mock.patch("lts_fleet.overseer.check_live_race_status", return_value=({}, False, "HTTP 503")):
            rep_err = run_race_check(self.cfg, auto_nudge=True, touch_unraced=True, check_problem_meta=False)
        self.assertFalse(rep_err["api_ok"])
        self.assertEqual(len(rep_err["clean"]), 0)
        self.assertEqual(len(rep_err["unverified"]), 2)
        self.assertAlmostEqual(lp.stat().st_mtime, old_t, delta=2.0)

        # 2. Transient pending-PR race -> populates raced_cache, does NOT write skip_targets.jsonl, deduplicates nudges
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

        # Plant 0-byte broken statement and 0-byte newer .olean -> must self-heal & delegate to backend.compile()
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

        # compile resolves workspace-root-relative path when CWD is inside workers/solver-a/open-math-agents/
        # scratch/ skips lint and surfaces #check output on exit 0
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

            # Production file exceeding overseer.max_proof_bytes rejected cleanly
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

        # 1. Verify handoff_proof recognizes submitter-2 heartbeat as ONLINE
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

        # 2. Plant corrupt JSON & dead submitter-2 processing item already in submitter-2 queue.tsv
        (self.cfg.paths.handoff_pending / "001_solver-a_corrupt.json").write_text("{bad json", encoding="utf-8")
        (self.cfg.paths.handoff_processing / "submitter-2__002_solver-a_already_q.json").write_text(
            json.dumps({"problem": "already_q", "worker": "a", "proof_stage": "missing.lean", "sha256": ""}),
            encoding="utf-8",
        )
        (self.cfg.paths.submitter_oma("submitter-2") / ".oma" / "batch" / "queue.tsv").write_text(
            "proofs/already_q.lean\tdeadbeef\n", encoding="utf-8"
        )

        # 3. Plant a raced proof (HTTP 410 settled) with lease -> moves to raced/, records raced_cache, releases lease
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

        # 4. atomic-submit: --verify-only uses check_only=True (zero queue.tsv mutation) + caches SHA256; live queues atomic_multi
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
        # settled_elsewhere reads raw["entries"] and excludes not_handed_out/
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

        # Strict def H1..H4 : Prop := after comment stripping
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

        # Warmup & erdosState-promoted solved in root_queue; research-open excluded from P1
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

        # Corrupt .tree_queue.json auto-rebuilds via backend.refresh_queues()
        self.cfg.paths.tree_queue.write_text("{corrupt", encoding="utf-8")
        stub = _StubBackend(self.cfg)
        with mock.patch("lts_fleet.backend.load_backend", return_value=stub):
            items = next_targets(self.cfg, worker="a", mode="tree", live_pending_check=False, unsharded=True)
        self.assertEqual(len(stub.refresh_reqs), 1)
        self.assertEqual(items[0]["target"], "stub-prob.R1.H1")

        # Pre-crash active claim surfaced in next_targets()
        claim_problem(self.cfg, "a", "precrash-prob.R1.H1", skip_remote_check=True)
        err_s = io.StringIO()
        with contextlib.redirect_stderr(err_s):
            next_targets(self.cfg, worker="a", mode="tree", live_pending_check=False, unsharded=True)
        self.assertIn("precrash-prob.R1.H1", err_s.getvalue())

        # discover next returns empty while paused
        pause_fleet(self.cfg, reason="test")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(next_targets(self.cfg, worker="a", mode="tree", live_pending_check=False), [])
        resume_fleet(self.cfg)

        # 6 concurrent refresh_tree_queue threads produce valid JSON with zero errors
        errs: list[Exception] = []

        def _ref_worker() -> None:
            try:
                refresh_tree_queue(self.cfg, max_depth=2, fetch_upstream=False)
            except Exception as exc:
                errs.append(exc)

        with mock.patch("lts_fleet.discover.resolve_newest_upstream_ref", return_value="HEAD"), \
             mock.patch("lts_fleet.discover._git_ls_tree_names", return_value=set()):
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

            # 3. discover refresh & discover next --json with unread nudge (stdout clean JSON, stderr has banner!)
            post_inbox_message(self.cfg, "a", "Notice for JSON test", severity="warn")
            rc, out, err = _run_cli(["discover", "next", "--worker", "a", "--no-live-check", "--unsharded", "--json"])
            self.assertEqual(rc, 0)
            parsed = json.loads(out)
            self.assertEqual(parsed[0]["target"], "stub-prob.R1.H1")
            self.assertIn("OVERSEER INBOX", err)

            # 4. inbox read & selective ack --id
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
            self.assertEqual(rc, 2)  # invalid numeric flag
            rc, _, _ = _run_cli(["overseer", "nudge", "--worker", "unknown-worker", "--message", "hi"])
            self.assertEqual(rc, 2)  # invalid numeric flag
            rc, out, _ = _run_cli(["overseer", "nudge", "--worker", "worker-b", "--message", "check file", "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["worker"], "b")
            rc, _, _ = _run_cli(["overseer", "prune-scratch", "--hours", "0"])
            self.assertEqual(rc, 2)  # unknown subcommand/option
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
                "schema_version": 2,
                "github_handle": "alice",
                "workspace_dir": str(self.ws),
                "pools": [
                    {
                        "name": "ag",
                        "harness": "antigravity",
                        "workers": 2,
                        "worker_names": ["a", "b"],
                    },
                    {
                        "name": "cc",
                        "harness": "claude-code",
                        "workers": 2,
                        "worker_names": ["c", "d"],
                    },
                ],
                "submission": {"submitters": 1},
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
            self.assertNotIn("Fleet note (", txt)  # <=10 workers omits >10 fleet lease-cap note header
            self.assertNotIn("caps active server desk leases", txt)
        ov_txt = (out_dir / "overseer.md").read_text(encoding="utf-8")
        self.assertIn("Core Pillar", ov_txt)
        self.assertNotIn("Optional Overseer", ov_txt)
        self.assertEqual(sorted(res4["overseer_by_harness"].keys()), ["antigravity", "claude-code"])
        self.assertTrue((out_dir / "overseer-antigravity.md").is_file())
        self.assertTrue((out_dir / "overseer-claude-code.md").is_file())
        cc_ov_txt = (out_dir / "overseer-claude-code.md").read_text(encoding="utf-8")
        self.assertIn("Harness Overseer (`claude-code`", cc_ov_txt)
        self.assertIn("Strict Provider-Boundary Isolation", cc_ov_txt)

        # Plant unrelated user note + shrink fleet to 2 workers / 1 harness -> stale solver-c/d & overseer-claude-code pruned
        user_note = out_dir / "notes.txt"
        user_note.write_text("keep me\n", encoding="utf-8")
        cfg2 = FleetConfig(
            {
                "schema_version": 2,
                "github_handle": "alice",
                "workspace_dir": str(self.ws),
                "pools": [
                    {
                        "name": "ag",
                        "harness": "antigravity",
                        "workers": 2,
                        "worker_names": ["a", "b"],
                    }
                ],
                "submission": {"submitters": 1},
            },
            self.cfg_path,
        )
        res2 = generate_ready_prompts(cfg2)
        self.assertEqual(
            sorted(res2["pruned_stale"]),
            ["overseer-claude-code.md", "solver-c.md", "solver-d.md"],
        )
        self.assertFalse((out_dir / "solver-c.md").exists())
        self.assertFalse((out_dir / "solver-d.md").exists())
        self.assertFalse((out_dir / "overseer-claude-code.md").exists())
        self.assertTrue((out_dir / "solver-a.md").is_file())
        self.assertTrue((out_dir / "overseer.md").is_file())
        self.assertTrue((out_dir / "overseer-antigravity.md").is_file())
        self.assertTrue(user_note.is_file())

    def test_daemon_ctl_lifecycle_idempotency_stale_reap_and_pid_identity(self) -> None:
        # Guarantee cleanup of any detached helper children even if an assertion fails
        self.addCleanup(lambda: down_fleet(self.cfg, timeout_sec=2.0))

        sleeper_cmd = [sys.executable, "-c", "import time; print('daemon_ready', flush=True); time.sleep(60)"]

        # 1. Start refresher + hygiene + submitter + submitter-2 in detached mode
        up1 = up_fleet(self.cfg, startup_wait_sec=0.25, cmd_builder=lambda _spec: list(sleeper_cmd))
        self.assertTrue(up1["ok"], up1)
        self.assertEqual({d["name"] for d in up1["daemons"]}, {"refresher", "hygiene", "submitter", "submitter-2"})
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
        self.assertEqual(st["running_count"], 4)
        audit_rep = run_audit(self.cfg)
        self.assertEqual(audit_rep["daemons"]["running_count"], 4)

        # 2. Idempotent second `up_fleet`: ZERO duplicate spawns, identical PIDs
        up2 = up_fleet(self.cfg, startup_wait_sec=0.1, cmd_builder=lambda _spec: list(sleeper_cmd))
        self.assertTrue(up2["ok"])
        self.assertTrue(all(d["status"] == "already_running" for d in up2["daemons"]))
        self.assertEqual({d["name"]: d["pid"] for d in up2["daemons"]}, pids1)

        # 3. Reduce submission.submitters to 1 while submitter-2 is alive -> down_fleet still stops stray submitter-2!
        self.cfg.data["submission"]["submitters"] = 1
        self.cfg.save()
        dn = down_fleet(self.cfg, timeout_sec=3.0)
        self.assertTrue(dn["ok"], dn)
        self.assertEqual({d["name"] for d in dn["daemons"]}, {"refresher", "hygiene", "submitter", "submitter-2"})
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

    # ---------- Targeted orchestration & lifecycle regressions ----------

    def test_managed_subprocess_interrupt_reap_restart_abort_and_submitter_unwind(self) -> None:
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

    def test_daemon_ctl_no_heartbeat_and_audit_excludes_daemon_ctl(self) -> None:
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

    def test_bwrap_submitter_conversion_guard_and_state_preservation(self) -> None:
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
        (oma_root / "tools" / "lint.py").write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n", encoding="utf-8")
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

    def test_compile_lean_file_checks_live_race_with_desk_taken(self) -> None:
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

    def test_doctor_tags_hints_and_init_validation(self) -> None:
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

    def test_cli_refresher_error_exit_interval_validation_and_zero_max_depth(self) -> None:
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

    def test_external_foreground_locks_running_total_prune_and_no_dup_spawn(self) -> None:
        # Configure 1 submitter so submitter-2 acts as a live unconfigured foreground daemon
        self.cfg.data["submission"]["submitters"] = 1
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

        hyg_lock, hyg_tok = _acquire_hygiene_singleton_lock(self.cfg)
        self.assertIsNotNone(hyg_lock)
        self.addCleanup(lambda: _release_hygiene_singleton_lock(hyg_lock, hyg_tok))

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
        self.assertEqual(st["expected_count"], 3)
        self.assertEqual(st["running_count"], 3)
        self.assertEqual(st["running_total"], 4)
        by_name = {d["name"]: d for d in st["daemons"]}
        self.assertEqual(set(by_name.keys()), {"refresher", "hygiene", "submitter", "submitter-2"})
        for nm, is_cfg in (("refresher", True), ("hygiene", True), ("submitter", True), ("submitter-2", False)):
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
        self.assertEqual({d["name"] for d in up_res["daemons"]}, {"refresher", "hygiene", "submitter"})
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
        self.assertEqual(cli_st["running_total"], 4)
        self.assertTrue(all(d["external"] and d["running"] for d in cli_st["daemons"]))

    def test_materialize_workspace_assets_copies_extras_repairs_empty_preserves_custom(self) -> None:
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

    # ---------- v0.4.0: HTTP dead-CI filter, fork sync, probe & frontier ----------

    def test_http_dead_ci_pr_filter_fork_sync_and_frontier(self) -> None:
        # 1. is_pr_ci_dead across empty, passing, pending, mixed, no-verdict+SKIPPED, and [batch] PRs
        pr_empty = {"number": 1, "title": "proofs/a.lean"}
        pr_passing = {
            "number": 2,
            "title": "proofs/b.lean",
            "statusCheckRollup": [{"name": "check", "status": "COMPLETED", "conclusion": "SUCCESS"}],
        }
        pr_pending = {
            "number": 3,
            "title": "proofs/c.lean",
            "statusCheckRollup": [{"name": "check", "status": "IN_PROGRESS", "conclusion": ""}],
        }
        pr_mixed_alive = {
            "number": 4,
            "title": "proofs/d.lean",
            "checks": [
                {"name": "lint", "status": "COMPLETED", "conclusion": "FAILURE"},
                {"name": "check", "status": "QUEUED", "conclusion": ""},
            ],
        }
        pr_dead_single = {
            "number": 5,
            "title": "proofs/e.lean",
            "statusCheckRollup": [
                {"name": "check", "status": "COMPLETED", "conclusion": "FAILURE"},
                {"name": "no-verdict", "status": "COMPLETED", "conclusion": "SUCCESS"},
                {"name": "optional-job", "status": "COMPLETED", "conclusion": "SKIPPED"},
            ],
        }
        pr_dead_batch = {
            "number": 6,
            "title": "[batch] 3 proofs",
            "statusCheckRollup": [
                {"name": "check", "status": "COMPLETED", "conclusion": "SKIPPED"},
                {"name": "batch-check", "status": "COMPLETED", "conclusion": "FAILURE"},
                {"name": "no-verdict-comment", "status": "COMPLETED", "conclusion": "SUCCESS"},
            ],
        }
        pr_alive_batch = {
            "number": 7,
            "title": "[batch] 2 proofs",
            "statusCheckRollup": [
                {"name": "check", "status": "COMPLETED", "conclusion": "SKIPPED"},
                {"name": "batch-check", "status": "IN_PROGRESS", "conclusion": ""},
            ],
        }

        self.assertFalse(is_pr_ci_dead(pr_empty))
        self.assertFalse(is_pr_ci_dead(pr_passing))
        self.assertFalse(is_pr_ci_dead(pr_pending))
        self.assertFalse(is_pr_ci_dead(pr_mixed_alive))
        self.assertTrue(is_pr_ci_dead(pr_dead_single))
        self.assertTrue(is_pr_ci_dead(pr_dead_batch))
        self.assertFalse(is_pr_ci_dead(pr_alive_batch))

        # 2. filter_alive_pending_prs partitions alive vs dead-CI PRs accurately
        alive, dead = filter_alive_pending_prs(
            [pr_empty, pr_passing, pr_pending, pr_mixed_alive, pr_dead_single, pr_dead_batch, pr_alive_batch]
        )
        self.assertEqual([p["number"] for p in alive], [1, 2, 3, 4, 7])
        self.assertEqual([p["number"] for p in dead], [5, 6])

        # query_pending_earliest_status excludes dead-CI open PRs by default (opt-in retain with ignore_dead_ci=False)
        pending_payload = json.dumps(
            {
                "earliest": {
                    "proofs/dead.lean": {
                        "by": "rival",
                        "pr": 55,
                        "statusCheckRollup": [
                            {"name": "check", "status": "COMPLETED", "conclusion": "FAILURE"},
                            {"name": "no-verdict", "status": "COMPLETED", "conclusion": "SUCCESS"},
                        ],
                    },
                    "proofs/live.lean": {
                        "by": "rival",
                        "pr": 56,
                        "statusCheckRollup": [
                            {"name": "check", "status": "IN_PROGRESS", "conclusion": ""},
                        ],
                    },
                }
            }
        )
        with mock.patch("lts_fleet.http_util.http_get_text", return_value=(200, pending_payload)):
            res_filt, ok_f, _ = query_pending_earliest_status(
                ["proofs/dead.lean", "proofs/live.lean"],
                cfg=self.cfg,
                use_cache=False,
                ignore_dead_ci=True,
            )
            res_raw, ok_r, _ = query_pending_earliest_status(
                ["proofs/dead.lean", "proofs/live.lean"],
                cfg=self.cfg,
                use_cache=False,
                ignore_dead_ci=False,
            )
        self.assertTrue(ok_f and ok_r)
        self.assertNotIn("proofs/dead.lean", res_filt)
        self.assertIn("proofs/live.lean", res_filt)
        self.assertIn("proofs/dead.lean", res_raw)

        # 3. sync_github_fork_upstream (missing gh, invalid owner, success, HTTP 409, timeout)
        with mock.patch.object(FleetConfig, "tool_bin", return_value=None):
            res_nogh = sync_github_fork_upstream(self.cfg)
        self.assertFalse(res_nogh["ok"])
        self.assertTrue(res_nogh.get("skipped"))

        with mock.patch.object(FleetConfig, "tool_bin", return_value="gh"):
            res_bad_owner = sync_github_fork_upstream(self.cfg, owner="bad/owner")
            self.assertFalse(res_bad_owner["ok"])
            self.assertTrue(res_bad_owner.get("skipped"))

            ok_cp = mock.Mock(
                returncode=0,
                stdout=json.dumps({"merge_type": "fast-forward", "message": "Successfully synced."}),
                stderr="",
            )
            with mock.patch("lts_fleet.http_util.subprocess.run", return_value=ok_cp) as m_run:
                res_ok = sync_github_fork_upstream(self.cfg)
            self.assertTrue(res_ok["ok"])
            self.assertEqual(res_ok["status"], "fast-forward")
            self.assertIn("repos/testuser/open-math-agents/merge-upstream", m_run.call_args.args[0])

            err_cp = mock.Mock(
                returncode=1,
                stdout=json.dumps({"status": "409", "message": "Merge conflict"}),
                stderr="gh: HTTP 409",
            )
            with mock.patch("lts_fleet.http_util.subprocess.run", return_value=err_cp):
                res_409 = sync_github_fork_upstream(self.cfg)
            self.assertFalse(res_409["ok"])
            self.assertEqual(res_409["status"], "http_409")

            with mock.patch(
                "lts_fleet.http_util.subprocess.run",
                side_effect=subprocess.TimeoutExpired(cmd=["gh"], timeout=20),
            ):
                res_to = sync_github_fork_upstream(self.cfg)
            self.assertFalse(res_to["ok"])
            self.assertEqual(res_to["status"], "timeout")

        # 4. probe_raw_file_exists (HEAD 200, HEAD 404, HEAD 405 -> Range GET 206)
        self.assertFalse(probe_raw_file_exists("", cfg=self.cfg))
        with mock.patch("lts_fleet.http_util._curl_bin", return_value="curl"):
            with mock.patch(
                "lts_fleet.http_util.subprocess.run",
                return_value=mock.Mock(returncode=0, stdout=b"HTTP/1.1 200 OK\r\n\r\n\n200\n", stderr=b""),
            ) as m_probe:
                self.assertTrue(probe_raw_file_exists("https://example.invalid/a.lean", cfg=self.cfg))
                self.assertIn("-I", m_probe.call_args.args[0])

            with mock.patch(
                "lts_fleet.http_util.subprocess.run",
                return_value=mock.Mock(returncode=0, stdout=b"HTTP/1.1 404 Not Found\r\n\r\n\n404\n", stderr=b""),
            ):
                self.assertFalse(probe_raw_file_exists("https://example.invalid/missing.lean", cfg=self.cfg))

            seq_res = [
                mock.Mock(returncode=0, stdout=b"HTTP/1.1 405 Method Not Allowed\r\n\r\n\n405\n", stderr=b""),
                mock.Mock(returncode=0, stdout=b"x\n206\n", stderr=b""),
            ]
            with mock.patch("lts_fleet.http_util.subprocess.run", side_effect=seq_res) as m_fb:
                self.assertTrue(probe_raw_file_exists("https://example.invalid/range.lean", cfg=self.cfg))
                self.assertEqual(m_fb.call_count, 2)
                self.assertIn("Range: bytes=0-0", m_fb.call_args_list[1].args[0])

        # 5. query_frontier parses response & honors shared api_backoff.json
        frontier_body = {"frontier": [{"rid": "p1.R1", "open": 1}, {"rid": "p2.R1", "open": 2}]}
        with mock.patch("lts_fleet.http_util.http_get_json", return_value=(200, frontier_body)) as m_fr:
            items = query_frontier(self.cfg, max_open=2, limit=50)
        self.assertEqual(len(items), 2)
        self.assertIn("maxOpen=2&limit=50", m_fr.call_args.args[0])

        self.cfg.paths.api_backoff_file.write_text(
            json.dumps({"until_epoch": time.time() + 120.0, "reason": "HTTP 429"}), encoding="utf-8"
        )
        self.addCleanup(lambda: self.cfg.paths.api_backoff_file.unlink(missing_ok=True))
        with mock.patch(
            "lts_fleet.http_util.http_get_json",
            side_effect=AssertionError("must skip HTTP call while backoff active"),
        ):
            self.assertEqual(query_frontier(self.cfg), [])
        self.cfg.paths.api_backoff_file.unlink(missing_ok=True)

    # ---------- v0.4.0: discover v2 closure, auditor, pool-tier routing & cooldown sharding ----------

    def test_discover_v2_tractability_transitive_closure_auditor_tier_and_cooldowns(self) -> None:
        # 1. Exact two-phase transitive parallel-reduction closure (partial batch vs full closure + multi-hop)
        graph = {
            "part.R1": ["part.R1.H1", "part.R1.H2", "part.R1.H3", "part.R1.H4"],
            "closedp.R1": ["closedp.R1.H1", "closedp.R1.H2"],
            "closedp.R2": ["closedp.R2.H1", "closedp.R2.H2"],
            "deepp.R1": ["deepp.R1.H1", "deepp.R1.H2"],
            "deepp.R1.H1.R1": ["deepp.R1.H1.R1.H1", "deepp.R1.H1.R1.H2"],
        }
        # Bare reduction ID "part.R1" in solved_nodes must NEVER close "part" or block remaining H4
        closed = compute_transitively_closed_nodes(
            {
                "part.R1",
                "part.R1.H1",
                "part.R1.H2",
                "part.R1.H3",
                "closedp.R1.H1",
                "closedp.R1.H2",
                "deepp.R1.H1.R1.H1",
                "deepp.R1.H1.R1.H2",
                "deepp.R1.H2",
            },
            graph,
        )
        self.assertNotIn("part", closed)
        self.assertNotIn("part.R1", closed)
        self.assertNotIn("part.R1.H4", closed)
        self.assertIn("closedp", closed)
        self.assertIn("deepp.R1.H1", closed)
        self.assertIn("deepp", closed)

        # Tractability scoring prefers compact bounded constructive existentials over long open conjectures
        hi_score = score_hypothesis_tractability("∃ n ≤ 20, n ∈ Finset.range 25 ∧ n = 7", file_size=1200)
        lo_score = score_hypothesis_tractability(
            "assuming grh this sequence is infinite " + ("∀ x : Nat, " * 50), file_size=120000
        )
        self.assertGreater(hi_score, lo_score)

        # 2. End-to-end refresh_queues_coordinated: partial batch keeps H4 open, full H1+H2 filters P.R2,
        # and $0 statement auditor blocks junk placeholder statements from both queues
        oma = self.cfg.paths.oma_root
        for sub in ("proofs", "reductions", "statements", "data"):
            (oma / sub).mkdir(parents=True, exist_ok=True)
        (oma / "data" / "catalog.json").write_text(json.dumps({"problems": []}), encoding="utf-8")

        # Partial batch: R1 + H1..H3 (R1 queued in submitter batch, H1..H3 proved -> H4 MUST stay open!)
        (oma / "reductions" / "part.R1.lean").write_text(
            "def H1 : Prop := True\ndef H2 : Prop := True\ndef H3 : Prop := True\ndef H4 : Prop := ∃ k ≤ 10, k = 3\n",
            encoding="utf-8",
        )
        for h in ("H1", "H2", "H3"):
            (oma / "proofs" / f"part.R1.{h}.lean").write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        (self.cfg.paths.submitter_oma("submitter") / ".oma" / "batch" / "queue.tsv").write_text(
            "reductions/part.R1.lean\tdeadbeef\n", encoding="utf-8"
        )

        # Closed parallel reduction: closedp.R1 has H1+H2 proved -> closes closedp AND filters closedp.R2!
        (oma / "reductions" / "closedp.R1.lean").write_text(
            "def H1 : Prop := True\ndef H2 : Prop := True\n", encoding="utf-8"
        )
        (oma / "reductions" / "closedp.R2.lean").write_text(
            "def H1 : Prop := True\ndef H2 : Prop := True\n", encoding="utf-8"
        )
        (oma / "proofs" / "closedp.R1.H1.lean").write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        (oma / "proofs" / "closedp.R1.H2.lean").write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")

        # Statement auditor: junk placeholder `: True :=` blocked; genuine Mathlib statement kept
        (oma / "statements" / "junk-stmt.lean").write_text(
            "import Mathlib\ntheorem junk_stmt : True := by sorry\n", encoding="utf-8"
        )
        (oma / "reductions" / "junk-stmt.R1.lean").write_text(
            "def H1 : Prop := ∃ n ≤ 5, n = 2\ndef H2 : Prop := ∃ n ≤ 5, n = 3\n", encoding="utf-8"
        )
        (oma / "statements" / "good-stmt.lean").write_text(
            "import Mathlib\ntheorem good_stmt (n : Nat) : n + 0 = n := by sorry\n", encoding="utf-8"
        )
        (oma / "reductions" / "good-stmt.R1.lean").write_text(
            "def H1 : Prop := ∃ n ≤ 12, n = 4\ndef H2 : Prop := ∀ k ∈ Finset.range 8, k < 8\n", encoding="utf-8"
        )

        refresh_queues_coordinated(self.cfg, kinds=("tree", "root"), max_depth=2, fetch_upstream=False)
        tq = json.loads(self.cfg.paths.tree_queue.read_text(encoding="utf-8"))
        rq = json.loads(self.cfg.paths.root_queue.read_text(encoding="utf-8"))
        t_by_rid = {it["rid"]: it for it in tq["items"]}
        r_ids = {it["id"] for it in rq["items"]}

        self.assertIn("part.R1", t_by_rid)
        self.assertEqual(t_by_rid["part.R1"]["targets"], ["part.R1.H4"])
        self.assertNotIn("closedp.R1", t_by_rid)
        self.assertNotIn("closedp.R2", t_by_rid)
        self.assertNotIn("junk-stmt.R1", t_by_rid)
        self.assertNotIn("junk-stmt", r_ids)
        self.assertIn("good-stmt.R1", t_by_rid)
        self.assertIn("good-stmt", r_ids)

        # 3. Pool-tier routing (rescue_only vs deep_and_rescue vs roots_and_leaves) & active-pool cooldown sharding
        ws_pool = self.ws / "pool_routing_ws"
        ws_pool.mkdir()
        cfg_p = FleetConfig(
            {
                "schema_version": 2,
                "github_handle": "testuser",
                "workspace_dir": str(ws_pool),
                "pools": [
                    {"name": "p_rescue", "harness": "claude-code", "workers": 1, "worker_names": ["r1"], "tier": "rescue_only"},
                    {"name": "p_deep", "harness": "codex", "workers": 1, "worker_names": ["d1"], "tier": "deep_and_rescue"},
                    {"name": "p_leaves", "harness": "antigravity", "workers": 2, "worker_names": ["l1", "l2"], "tier": "roots_and_leaves"},
                ],
                "submission": {"submitters": 1},
            },
            ws_pool / "fleet.config.json",
        )
        cfg_p.save()
        cfg_p.paths.ensure_runtime_dirs()

        # Deposit one open rescue bundle with real proven helper + sorry
        partial_lean = ws_pool / "partial_resc.lean"
        partial_lean.write_text(
            "import Mathlib\nlemma helper_ok : True := trivial\ntheorem OMA.solution : True := by sorry\n",
            encoding="utf-8",
        )
        r_res = create_rescue_bundle(cfg_p, "l1", "resc-target.R1.H1", partial_lean, reason="timeout")
        self.assertTrue(r_res["ok"], r_res)

        # Seed tree_queue (depth-1 P3 gem + depth-2 tree) and root_queue (depth-0 known root)
        cfg_p.paths.tree_queue.write_text(
            json.dumps(
                {
                    "refreshed_epoch": int(time.time()),
                    "items": [
                        {
                            "tier": "P3_untouched_gems",
                            "priority": 3,
                            "rid": "leaf-gem.R1",
                            "root": "leaf-gem",
                            "kind": "community",
                            "depth": 1,
                            "total_h": 2,
                            "done_hs": [],
                            "open_hs": ["H1"],
                            "tractability_score": 45.0,
                            "targets": ["leaf-gem.R1.H1"],
                        },
                        {
                            "tier": "P2_fresh_sweep",
                            "priority": 2,
                            "rid": "deep-tree.R1.H1.R1",
                            "root": "deep-tree",
                            "kind": "known",
                            "depth": 2,
                            "total_h": 2,
                            "done_hs": ["H2"],
                            "open_hs": ["H1"],
                            "tractability_score": 40.0,
                            "targets": ["deep-tree.R1.H1.R1.H1"],
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )
        cfg_p.paths.root_queue.write_text(
            json.dumps(
                {
                    "refreshed_epoch": int(time.time()),
                    "items": [
                        {
                            "id": "root-known",
                            "pool": "known",
                            "kind": "known",
                            "difficulty": 10,
                            "tractability_score": 50.0,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )

        # rescue_only receives ONLY RESCUE bundles
        r1_out = next_targets(cfg_p, worker="r1", mode="tree", live_pending_check=False, unsharded=True)
        self.assertEqual([x["target"] for x in r1_out], ["resc-target.R1.H1"])
        self.assertEqual(r1_out[0]["tier"], "RESCUE")

        # deep_and_rescue prioritizes RESCUE, then depth-2 ahead of depth-1 and root
        d1_out = next_targets(cfg_p, worker="d1", mode="tree", live_pending_check=False, unsharded=True)
        d1_ids = [x["target"] for x in d1_out]
        self.assertEqual(d1_ids[0], "resc-target.R1.H1")
        self.assertLess(d1_ids.index("deep-tree.R1.H1.R1.H1"), d1_ids.index("leaf-gem.R1.H1"))
        self.assertLess(d1_ids.index("deep-tree.R1.H1.R1.H1"), d1_ids.index("root-known"))

        # roots_and_leaves excludes RESCUE and puts root & depth-1 compact P3 ahead of depth-2
        l1_out = next_targets(cfg_p, worker="l1", mode="tree", live_pending_check=False, unsharded=True)
        l1_ids = [x["target"] for x in l1_out]
        self.assertNotIn("resc-target.R1.H1", l1_ids)
        self.assertLess(l1_ids.index("root-known"), l1_ids.index("deep-tree.R1.H1.R1.H1"))
        self.assertLess(l1_ids.index("leaf-gem.R1.H1"), l1_ids.index("deep-tree.R1.H1.R1.H1"))

        # Active-pool cooldown sharding: cooling workers get [] and are excluded from shard denominator
        set_worker_cooldown(cfg_p, worker="l2", seconds=3600, reason="quota")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(next_targets(cfg_p, worker="l2", mode="tree", live_pending_check=False), [])
        self.assertEqual(_active_shard_workers(cfg_p, exclude_rescue_only=True), ["d1", "l1"])

        # Cooling d1 too leaves l1 as sole active queue worker -> sharded next_targets covers 100% of queue items
        set_worker_cooldown(cfg_p, worker="d1", seconds=3600, reason="quota")
        self.assertEqual(_active_shard_workers(cfg_p, exclude_rescue_only=True), ["l1"])
        l1_sharded = next_targets(cfg_p, worker="l1", mode="tree", live_pending_check=False, unsharded=False)
        self.assertEqual({x["target"] for x in l1_sharded}, {"root-known", "leaf-gem.R1.H1", "deep-tree.R1.H1.R1.H1"})

    # ---------- v0.4.0: submitter 2h live cache, conflict guards, FIFO tickets & retries ----------

    def test_submitter_v2_live_sha256_cache_conflict_guards_fifo_and_retries(self) -> None:
        stub = _StubBackend(self.cfg)
        w_oma = self.cfg.paths.worker_oma("a")
        sub_oma = self.cfg.paths.submitter_oma("submitter")

        # 1. Live 2-hour exact-SHA256 verification cache hit & TTL expiry
        (w_oma / "reductions" / "cachep.R1.lean").write_text("def H1 : Prop := True\n", encoding="utf-8")
        (w_oma / "proofs" / "cachep.R1.H1.lean").write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        with mock.patch("lts_fleet.submitter.load_backend", return_value=stub), \
             mock.patch("lts_fleet.submitter._check_upstream_conflicts", return_value=[]), \
             mock.patch("lts_fleet.submitter._run_oma_send", return_value=(0, "sent ok")), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(run_atomic_submit(self.cfg, "a", ["cachep.R1", "cachep.R1.H1"], verify_only=False), 0)
            self.assertEqual(run_submitter_daemon(self.cfg, sub_name="submitter", once=True), 0)
        self.assertEqual(len(stub.verify_reqs), 2)
        cache_files = list(self.cfg.paths.verify_cache_dir.glob("*.json"))
        self.assertEqual(len(cache_files), 2)

        # Second identical live atomic bundle hits 2h cache -> ZERO new backend.verify calls!
        stub.verify_reqs.clear()
        (sub_oma / ".oma" / "batch" / "queue.tsv").unlink(missing_ok=True)
        with mock.patch("lts_fleet.submitter.load_backend", return_value=stub), \
             mock.patch("lts_fleet.submitter._check_upstream_conflicts", return_value=[]), \
             mock.patch("lts_fleet.submitter._run_oma_send", return_value=(0, "sent ok")), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(run_atomic_submit(self.cfg, "a", ["cachep.R1", "cachep.R1.H1"], verify_only=False), 0)
            self.assertEqual(run_submitter_daemon(self.cfg, sub_name="submitter", once=True), 0)
        self.assertEqual(len(stub.verify_reqs), 0)
        q_txt = (sub_oma / ".oma" / "batch" / "queue.tsv").read_text(encoding="utf-8")
        self.assertIn("reductions/cachep.R1.lean", q_txt)
        self.assertIn("proofs/cachep.R1.H1.lean", q_txt)
        res_rows = [
            json.loads(ln)
            for ln in self.cfg.paths.handoff_results.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        self.assertEqual(
            [r for r in res_rows if r.get("event") == "atomic_bundle_ok"][-1]["cache_hits"],
            2,
        )

        # Expiry > 2 hours unlinks stale cache entry and returns None
        cf = cache_files[0]
        rec = json.loads(cf.read_text(encoding="utf-8"))
        rec["ts_epoch"] = time.time() - (VERIFY_CACHE_TTL_SEC + 30)
        cf.write_text(json.dumps(rec), encoding="utf-8")
        self.assertIsNone(_load_verify_cache_entry(self.cfg, cf.stem))
        self.assertFalse(cf.exists())

        # 2. Foreign-claim guard exit 3 (another worker holds ancestor/root claim)
        claim_problem(self.cfg, "b", "fguard", skip_remote_check=True)
        (w_oma / "reductions" / "fguard.R1.lean").write_text("def H1 : Prop := True\n", encoding="utf-8")
        (w_oma / "proofs" / "fguard.R1.H1.lean").write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        err_fg = io.StringIO()
        with contextlib.redirect_stderr(err_fg):
            rc_fg = run_atomic_submit(self.cfg, "a", ["fguard.R1", "fguard.R1.H1"], verify_only=False)
        self.assertEqual(rc_fg, 3)
        self.assertIn("FOREIGN_CLAIM_ABORT", err_fg.getvalue())

        # 3. Pre-verify upstream conflict guard exit 4 & daemon pre-send upstream conflict rollback
        (w_oma / "reductions" / "uconf.R1.lean").write_text("def H1 : Prop := True\n", encoding="utf-8")
        (w_oma / "proofs" / "uconf.R1.H1.lean").write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        with mock.patch("lts_fleet.submitter._check_upstream_conflicts", return_value=["proofs/uconf.lean"]), \
             contextlib.redirect_stderr(io.StringIO()):
            rc_uc = run_atomic_submit(self.cfg, "a", ["uconf.R1", "uconf.R1.H1"], verify_only=False)
        self.assertEqual(rc_uc, 4)
        self.assertIsNotNone(find_raced_cache(self.cfg, "uconf"))

        # Pre-send upstream conflict inside daemon: pre-verify passes ([]), pre-send sees upstream conflict -> rolls back!
        (sub_oma / ".oma" / "batch" / "queue.tsv").unlink(missing_ok=True)
        (w_oma / "reductions" / "pconf.R1.lean").write_text("def H1 : Prop := True\n", encoding="utf-8")
        (w_oma / "proofs" / "pconf.R1.H1.lean").write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        with mock.patch("lts_fleet.submitter._check_upstream_conflicts", return_value=[]), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(run_atomic_submit(self.cfg, "a", ["pconf.R1", "pconf.R1.H1"], verify_only=False), 0)

        with mock.patch("lts_fleet.submitter.load_backend", return_value=stub), \
             mock.patch(
                 "lts_fleet.submitter._check_upstream_conflicts",
                 side_effect=[[], ["reductions/pconf.R1.lean"]],
             ), \
             mock.patch("lts_fleet.submitter._run_oma_send") as m_send, \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(run_submitter_daemon(self.cfg, sub_name="submitter", once=True), 0)
        m_send.assert_not_called()
        self.assertFalse((sub_oma / ".oma" / "batch" / "queue.tsv").exists())
        self.assertTrue(any("pconf" in p.name for p in self.cfg.paths.handoff_raced.glob("*.json")))

        # 4. FIFO atomic ticket queue + dead-PID reap
        dead_ticket = self.cfg.paths.atomic_tickets_dir / "00000000000000000001_99999999_deadbeef.ticket"
        dead_ticket.write_text(
            json.dumps({"label": "dead", "pid": 99999999, "boot_id": "dead-boot", "proc_start": "dead"}),
            encoding="utf-8",
        )
        t1 = _acquire_atomic_fifo_ticket(self.cfg, "lane-1", timeout_sec=5.0, poll_sec=0.02)
        self.assertFalse(dead_ticket.exists())  # dead-PID ticket reaped!

        t2_acquired = threading.Event()
        t2_box: list[Path] = []

        def _waiter() -> None:
            tk = _acquire_atomic_fifo_ticket(self.cfg, "lane-2", timeout_sec=5.0, poll_sec=0.02)
            t2_box.append(tk)
            t2_acquired.set()

        th = threading.Thread(target=_waiter, daemon=True)
        th.start()
        time.sleep(0.08)
        self.assertFalse(t2_acquired.is_set())  # strictly blocked behind t1!
        _release_atomic_fifo_ticket(t1)
        self.assertTrue(t2_acquired.wait(timeout=3.0))
        th.join(timeout=2.0)
        self.assertEqual(len(t2_box), 1)
        _release_atomic_fifo_ticket(t2_box[0])
        self.assertEqual(list(self.cfg.paths.atomic_tickets_dir.glob("*.ticket")), [])

        # 5. Transient glibc NPTL exit 134 retry classification + in-place retries
        self.assertTrue(_is_transient_verify_error(134, "Fatal glibc error: __pthread_mutex_cond_lock"))
        self.assertFalse(_is_transient_verify_error(1, "type mismatch"))
        self.assertFalse(_is_transient_verify_error(75, "REMOTE_UNAVAILABLE"))

        attempts = {"n": 0}

        def _flaky_134(req: VerifyRequest) -> VerifyResult:
            attempts["n"] += 1
            if attempts["n"] < 3:
                return VerifyResult(134, 0.01, 0.0, "Fatal glibc error: __pthread_mutex_cond_lock", "stub-remote")
            return VerifyResult(0, 0.01, 0.0, "ok", "stub-remote")

        stub.verify_handler = _flaky_134
        vr = _verify_with_inplace_retries(
            stub,
            VerifyRequest("submitter", "flaky", w_oma / "proofs" / "cachep.R1.H1.lean", sub_oma, self.cfg.paths.submitter_fc("submitter"), check_only=True),
            sub_oma=sub_oma,
            max_retries=3,
            base_backoff_sec=0.001,
        )
        self.assertEqual(vr.exit_code, 0)
        self.assertEqual(attempts["n"], 3)

        # 6. Dual .oma/batch/{lock,send.lock} dead-PID cleanup (preserving live PID lock)
        bdir = sub_oma / ".oma" / "batch"
        for lname in ("lock", "send.lock"):
            ld = bdir / lname
            ld.mkdir(parents=True, exist_ok=True)
            (ld / "pid").write_text("99999999\n", encoding="utf-8")
        cleaned = _cleanup_dead_batch_locks(sub_oma)
        self.assertEqual(cleaned, [".oma/batch/lock", ".oma/batch/send.lock"])
        self.assertFalse((bdir / "lock").exists())
        self.assertFalse((bdir / "send.lock").exists())

        live_ld = bdir / "send.lock"
        live_ld.mkdir(parents=True, exist_ok=True)
        (live_ld / "pid").write_text(f"{os.getpid()}\n", encoding="utf-8")
        self.addCleanup(lambda: _rmtree_safe(live_ld))
        self.assertEqual(_cleanup_dead_batch_locks(sub_oma), [])
        self.assertTrue(live_ld.is_dir())
        _rmtree_safe(live_ld)

        # 7. REMOTE_UNAVAILABLE (exit 75) requeues cleanly to pending/ while STILL flushing existing local queue.tsv!
        p75 = w_oma / "proofs" / "rem75.lean"
        p75.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(handoff_proof(self.cfg, "a", "rem75"), 0)
        (bdir / "queue.tsv").write_text("proofs/existing_local.lean\tabc123\n", encoding="utf-8")
        stub.verify_handler = lambda _req: VerifyResult(75, 0.01, 0.0, "REMOTE_UNAVAILABLE: ssh host unreachable", "stub-remote")
        with mock.patch("lts_fleet.submitter.load_backend", return_value=stub), \
             mock.patch("lts_fleet.submitter.check_live_race_status", return_value=({}, True, "")), \
             mock.patch("lts_fleet.submitter._run_oma_send", return_value=(0, "flushed ok")) as m_flush, \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(run_submitter_daemon(self.cfg, sub_name="submitter", once=True), 0)
        self.assertEqual(len(list(self.cfg.paths.handoff_pending.glob("*rem75*.json"))), 1)
        self.assertEqual(list(self.cfg.paths.handoff_processing.glob("*.json")), [])
        self.assertFalse(any("rem75" in p.name for p in self.cfg.paths.handoff_failed.glob("*.json")))
        m_flush.assert_called_once()

    # ---------- v0.4.0: overseer velocity, state clocks, flags & validate_config ----------

    def test_overseer_v2_verified_solves_per_hour_state_and_velocity_flags(self) -> None:
        host = HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0)

        # 1. Clean idle fleet reports explicit NO_AUTO_FLAGS (never empty list)
        clean_rep = run_audit(self.cfg, host=host, read_only=True)
        self.assertEqual(clean_rep["fleet_flags"], ["NO_AUTO_FLAGS"])
        for w_rec in clean_rep["workers"]:
            self.assertEqual(w_rec["flags"], ["NO_AUTO_FLAGS"])

        # 2. BLOCKED_EXTERNAL active-clock freeze (vs active clock advancing while unblocked)
        run_audit(self.cfg, host=host, read_only=False)
        st_path = self.cfg.paths.overseer_state_file
        st_obj = json.loads(st_path.read_text(encoding="utf-8"))
        st_obj["last_tick_epoch"] = time.time() - 600.0
        st_obj["fleet_active_seconds_since_solve"] = 0.0
        st_path.write_text(json.dumps(st_obj), encoding="utf-8")
        unblk_rep = run_audit(self.cfg, host=host, read_only=False)
        active_before = float(unblk_rep["active_seconds_since_solve"])
        self.assertGreater(active_before, 500.0)

        block_external(self.cfg, "remote compile cluster offline")
        st_obj = json.loads(st_path.read_text(encoding="utf-8"))
        st_obj["last_tick_epoch"] = time.time() - 1800.0
        st_path.write_text(json.dumps(st_obj), encoding="utf-8")
        blk_rep = run_audit(self.cfg, host=host, read_only=False)
        self.assertAlmostEqual(float(blk_rep["active_seconds_since_solve"]), active_before, delta=1.0)
        self.assertTrue(all(w["state"] == "BLOCKED_EXTERNAL" for w in blk_rep["workers"]))
        self.assertFalse(any(f.startswith("IDLE_OR_STALLED") for w in blk_rep["workers"] for f in w["flags"]))
        unblock_external(self.cfg)

        # 3. compute_verified_solves_per_hour + THROUGHPUT_ASYMMETRY + WIN_HARVEST_DUE
        now = time.time()
        site_tsv = self.cfg.paths.submitter_oma("submitter") / ".oma" / "batch" / "site.tsv"
        site_lines = [
            f"{int(now - 900)}\tsubmitter\tproofs/vel-a1.lean\treceipt 101",
            f"{int(now - 800)}\tsubmitter\tproofs/vel-a2.lean\treceipt 102",
            f"{int(now - 700)}\tsubmitter\tproofs/vel-rej.lean\trejected: identical_to_a_queued_receipt",
        ]
        site_tsv.write_text("\n".join(site_lines) + "\n", encoding="utf-8")
        # 6 solves for worker-a (vel-a1 & vel-a2 deduplicate with site.tsv!), 1 for worker-b, 1 for worker-c
        for idx in range(1, 7):
            log_event(self.cfg, "a", "submit_ok", touch_hb=False, problem=f"vel-a{idx}")
        log_event(self.cfg, "b", "submit_ok", touch_hb=False, problem="vel-b1")
        log_event(self.cfg, "c", "submit_ok", touch_hb=False, problem="vel-c1")

        vel = compute_verified_solves_per_hour(self.cfg)
        self.assertEqual(vel["fleet"]["total_verified"], 8)  # rejected row excluded; duplicates merged!
        self.assertEqual(vel["by_worker"]["a"]["total"], 6)
        self.assertGreaterEqual(vel["by_worker"]["a"]["1h"], 5.5)

        asym_rep = run_audit(self.cfg, host=host, read_only=True)
        self.assertTrue(any(f.startswith("THROUGHPUT_ASYMMETRY") and "worker-a" in f for f in asym_rep["fleet_flags"]))
        self.assertTrue(any(f.startswith("WIN_HARVEST_DUE") and "worker-a" in f for f in asym_rep["fleet_flags"]))

        # 4. BACKLOG_PRESSURE when pending count meets threshold or oldest pending exceeds limit
        self.cfg.data["overseer"]["backlog_warn_count"] = 2
        p_files = [self.cfg.paths.handoff_pending / f"bp_{i}.json" for i in range(2)]
        for pf in p_files:
            pf.write_text(json.dumps({"problem": pf.stem}), encoding="utf-8")
        bp_rep = run_audit(self.cfg, host=host, read_only=True)
        self.assertTrue(any(f.startswith("BACKLOG_PRESSURE") for f in bp_rep["fleet_flags"]))
        for pf in p_files:
            pf.unlink(missing_ok=True)
        self.cfg.data["overseer"]["backlog_warn_count"] = 15

        # 5. CROSS_WINDOW_RETRY_BURN accumulates across audit windows and resets on material prod .lean write
        self.cfg.data["overseer"]["cross_window_retry_threshold"] = 4
        burn_file = self.cfg.paths.worker_oma("b") / "proofs" / "burn.lean"
        burn_file.write_text("-- initial attempt\n", encoding="utf-8")
        old_mt = time.time() - 120.0
        os.utime(burn_file, (old_mt, old_mt))
        run_audit(self.cfg, host=host, read_only=False)  # seed baseline code hash

        # Window 1: 2 compile failures
        time.sleep(0.02)
        log_event(self.cfg, "b", "compile", touch_hb=False, rc=1, file="burn.lean")
        log_event(self.cfg, "b", "compile", touch_hb=False, rc=1, file="burn.lean")
        r_w1 = run_audit(self.cfg, host=host, read_only=False)
        wb1 = next(w for w in r_w1["workers"] if w["worker"] == "b")
        self.assertEqual(wb1["retry_burn_count"], 2)

        # Window 2: 2 more compile failures without editing burn.lean -> CROSS_WINDOW_RETRY_BURN fires!
        time.sleep(0.02)
        log_event(self.cfg, "b", "compile", touch_hb=False, rc=1, file="burn.lean")
        log_event(self.cfg, "b", "compile", touch_hb=False, rc=1, file="burn.lean")
        r_w2 = run_audit(self.cfg, host=host, read_only=False)
        wb2 = next(w for w in r_w2["workers"] if w["worker"] == "b")
        self.assertGreaterEqual(wb2["retry_burn_count"], 4)
        self.assertTrue(any(f.startswith("CROSS_WINDOW_RETRY_BURN") for f in wb2["flags"]))

        # Material prod .lean code write -> resets retry_burn_count to 0 and clears CROSS_WINDOW_RETRY_BURN!
        burn_file.write_text("theorem OMA.solution : True := trivial -- refactored v2\n", encoding="utf-8")
        fresh_mt = time.time() + 1.0
        os.utime(burn_file, (fresh_mt, fresh_mt))
        r_w3 = run_audit(self.cfg, host=host, read_only=False)
        wb3 = next(w for w in r_w3["workers"] if w["worker"] == "b")
        self.assertEqual(wb3["retry_burn_count"], 0)
        self.assertFalse(any(f.startswith("CROSS_WINDOW_RETRY_BURN") for f in wb3["flags"]))

        # 6. SYSTEMIC_STEP_BACK_DUE + ack_step_back
        self.cfg.data["overseer"]["step_back_every_n_solves"] = 5
        sb_rep = run_audit(self.cfg, host=host, read_only=False)
        self.assertTrue(any(f.startswith("SYSTEMIC_STEP_BACK_DUE") for f in sb_rep["fleet_flags"]))
        ack_res = ack_step_back(self.cfg)
        self.assertTrue(ack_res["ok"])
        self.assertEqual(ack_res["last_step_back_solves"], 8)
        self.assertEqual(ack_res["next_due_at_solves"], 13)
        sb_after = run_audit(self.cfg, host=host, read_only=False)
        self.assertFalse(any(f.startswith("SYSTEMIC_STEP_BACK_DUE") for f in sb_after["fleet_flags"]))

        # 7. validate_config checks valid v2, warnings, and invalid schema/threshold errors
        v_ok = validate_config(self.cfg)
        self.assertTrue(v_ok["ok"], v_ok)
        self.assertEqual(v_ok["errors"], [])

        bad_cfg = FleetConfig(self.cfg.data, self.cfg_path)
        bad_cfg.data["resources"]["lean_memory_mb"] = 32768
        bad_cfg.data["overseer"]["ci_memory_ceiling_mb"] = 16384
        bad_cfg.data["overseer"]["claim_warn_minutes"] = 25
        bad_cfg.data["overseer"]["claim_stale_minutes"] = 10
        bad_cfg.data["overseer"]["asymmetry_harvest_ratio"] = 0.8
        bad_cfg.data["overseer"]["transient_skip_reason_patterns"] = ["[unclosed-regex"]
        bad_cfg.data["discovery"]["max_depth"] = 3
        bad_cfg.data["discovery"]["block_depth_gte"] = 3
        v_bad = validate_config(bad_cfg)
        self.assertFalse(v_bad["ok"])
        self.assertGreaterEqual(len(v_bad["errors"]), 4)
        self.assertTrue(any("DOWNSTREAM_LIMIT_PARITY" in w for w in v_bad["warnings"]))

    # ---------- v0.4.0: hygiene daemon tick, soundness nudge, orphan guard & blocker recovery ----------

    def test_hygiene_daemon_tick_snapshot_soundness_orphan_guard_and_blocker_recovery(self) -> None:
        host = HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0)

        # Plant a production soundness violation & a dead-PID stranded batch lock
        bad_proof = self.cfg.paths.worker_oma("a") / "proofs" / "bad_ax.lean"
        bad_proof.write_text("axiom fake : False\ntheorem OMA.solution : False := fake\n", encoding="utf-8")
        stranded_lock = self.cfg.paths.submitter_oma("submitter") / ".oma" / "batch" / "send.lock"
        stranded_lock.mkdir(parents=True, exist_ok=True)
        (stranded_lock / "pid").write_text("99999999\n", encoding="utf-8")

        # 1. run_hygiene_tick(force_all=True) -> read_hygiene_snapshot & incremental soundness auto-nudge
        state: dict = {}
        with mock.patch("lts_fleet.overseer.probe_host", return_value=host), \
             mock.patch("lts_fleet.overseer.check_live_race_status", return_value=({}, True, "")), \
             mock.patch("lts_fleet.hygiene._enumerate_processes", return_value=([], "")):
            snap = run_hygiene_tick(self.cfg, state=state, force_all=True)

        self.assertTrue(self.cfg.paths.hygiene_snapshot_file.is_file())
        self.assertIn("submitter/.oma/batch/send.lock", snap["hygiene"]["cleaned_batch_locks"])
        self.assertEqual(len(snap["hygiene"]["soundness_alerts"]), 1)
        self.assertTrue(snap["hygiene"]["soundness_alerts"][0]["nudged"])
        self.assertEqual(len(read_inbox(self.cfg, "a", unread_only=True)), 1)

        loaded = read_hygiene_snapshot(self.cfg, max_age_sec=120.0)
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded["hygiene"]["soundness_checked"], 1)
        self.assertIsNone(read_hygiene_snapshot(self.cfg, max_age_sec=-1.0))

        # run_audit(from_snapshot=True) returns fresh hygiene snapshot directly
        snap_audit = run_audit(self.cfg, from_snapshot=True)
        self.assertTrue(snap_audit.get("from_snapshot"))

        # Second non-forced tick respects mtime cache & alert deduplication (still 1 unread nudge)
        state["last_spot_check_epoch"] = 0.0
        with mock.patch("lts_fleet.overseer.probe_host", return_value=host), \
             mock.patch("lts_fleet.overseer.check_live_race_status", return_value=({}, True, "")), \
             mock.patch("lts_fleet.hygiene._enumerate_processes", return_value=([], "")):
            snap2 = run_hygiene_tick(self.cfg, state=state, force_all=False)
        self.assertEqual(snap2["hygiene"]["soundness_checked"], 0)
        self.assertEqual(len(read_inbox(self.cfg, "a", unread_only=True)), 1)

        # Stale snapshot (> max_age_sec) returns None
        raw_snap = json.loads(self.cfg.paths.hygiene_snapshot_file.read_text(encoding="utf-8"))
        raw_snap["ts_epoch"] = time.time() - 500.0
        self.cfg.paths.hygiene_snapshot_file.write_text(json.dumps(raw_snap), encoding="utf-8")
        self.assertIsNone(read_hygiene_snapshot(self.cfg, max_age_sec=120.0))

        # 2. sweep_worker_orphans enforces strict <ws>/workers/ path boundary and PID identity
        in_ws_a = str(self.cfg.paths.workers_dir / "solver-a" / "open-math-agents" / "lean")
        in_ws_b = str(self.cfg.paths.workers_dir / "solver-b" / "open-math-agents" / "lean")
        outside_ws = str(self.ws / "other_project" / "lean")
        fake_procs = [
            {"pid": 50001, "ppid": 99999999, "rss_mb": 512.0, "cmdline": f"lean {in_ws_a}"},
            {"pid": 50002, "ppid": os.getpid(), "rss_mb": 20000.0, "cmdline": f"lean {in_ws_b}"},
            {"pid": 50003, "ppid": 99999999, "rss_mb": 30000.0, "cmdline": f"lean {outside_ws}"},
            {"pid": os.getpid(), "ppid": 99999999, "rss_mb": 30000.0, "cmdline": f"python {in_ws_a}"},
        ]
        with mock.patch("lts_fleet.hygiene._enumerate_processes", return_value=(fake_procs, "")), \
             mock.patch("lts_fleet.hygiene.pid_is_alive", side_effect=lambda p, **kw: p == os.getpid()), \
             mock.patch("lts_fleet.hygiene._terminate_verified_pid", return_value=True) as m_term, \
             mock.patch("lts_fleet.hygiene.process_start_id", return_value="start-tok"):
            rep_ro = sweep_worker_orphans(self.cfg, enforce=False)
            self.assertEqual({f["pid"] for f in rep_ro["flagged"]}, {50001, 50002})
            self.assertEqual(rep_ro["reaped"], [])
            m_term.assert_not_called()

            rep_enf = sweep_worker_orphans(self.cfg, enforce=True)
            self.assertEqual({f["pid"] for f in rep_enf["reaped"]}, {50001, 50002})
            killed_pids = {c.args[0] for c in m_term.call_args_list}
            self.assertEqual(killed_pids, {50001, 50002})

        # 3. check_external_blocker_recovery (probe rc=0 + watched file mtime + recheck deadline + dedup)
        dep_file = self.ws / "dep_ready.txt"
        dep_file.write_text("v1\n", encoding="utf-8")
        self.cfg.data["overseer"]["external_blocker"] = {
            "probe_cmd": [sys.executable, "-c", "import sys; sys.exit(0)"],
            "watch_files": ["dep_ready.txt"],
            "max_blocked_hours_before_recheck": 0.01,
        }
        flag_p = block_external(self.cfg, "waiting for upstream maintenance")
        old_flag_t = time.time() - 120.0
        os.utime(flag_p, (old_flag_t, old_flag_t))
        dep_file.write_text("v2\n", encoding="utf-8")
        new_dep_t = time.time() + 1.0
        os.utime(dep_file, (new_dep_t, new_dep_t))

        blk_state: dict = {}
        rec1 = check_external_blocker_recovery(self.cfg, state=blk_state)
        self.assertTrue(rec1["active"])
        self.assertEqual(rec1["probe_rc"], 0)
        self.assertEqual(
            set(rec1["published"]),
            {"EXTERNAL_BLOCKER_RECOVERED", "EXTERNAL_DEPENDENCY_CHANGED", "BLOCKER_RECHECK_DUE"},
        )
        bus_evs = read_bus_events(self.cfg, limit=20)
        self.assertTrue({"EXTERNAL_BLOCKER_RECOVERED", "EXTERNAL_DEPENDENCY_CHANGED", "BLOCKER_RECHECK_DUE"}.issubset({e["event_type"] for e in bus_evs}))

        # Immediate re-check deduplicates already-published advisories
        rec2 = check_external_blocker_recovery(self.cfg, state=blk_state)
        self.assertEqual(rec2["published"], [])
        unblock_external(self.cfg)
        self.assertFalse(check_external_blocker_recovery(self.cfg, state=blk_state)["active"])

        # 4. daemon_ctl includes hygiene & strictly ignores pool_*.json worker records
        self.assertIn("hygiene", [s.name for s in expected_daemons(self.cfg)])
        self.assertEqual([s.name for s in expected_daemons(self.cfg, only="hygiene")], ["hygiene"])

        pool_rec = self.cfg.paths.daemons_dir / "pool_default_a.json"
        pool_rec.write_text(
            json.dumps({"kind": "pool_worker", "pool": "default", "worker": "a", "pid": 99999999}),
            encoding="utf-8",
        )
        self.addCleanup(lambda: pool_rec.unlink(missing_ok=True))
        dst = daemon_status(self.cfg)
        self.assertNotIn("pool_default_a", [d["name"] for d in dst["daemons"]])
        dn = down_fleet(self.cfg, timeout_sec=1.0)
        self.assertTrue(dn["ok"])
        self.assertTrue(pool_rec.is_file())

    # ---------- v0.4.0: MCP JSON-RPC server (23 tools, prompts, 6 resources, stdio & HTTP) ----------

    def test_mcp_server_jsonrpc_23_tools_prompts_resources_stdio_and_http(self) -> None:
        self.cfg.data["backend"]["options"] = {"api_key": "super-secret-value-123"}
        self.cfg.save()
        disp = FleetMcpDispatcher(self.cfg)

        # 1. initialize + notification + tools/list (exact 23 tools)
        init_r = disp.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}})
        self.assertEqual(init_r["result"]["protocolVersion"], "2025-03-26")
        self.assertEqual(init_r["result"]["serverInfo"]["name"], "lefttosolve-fleet")
        self.assertIsNone(disp.handle_request({"jsonrpc": "2.0", "method": "notifications/initialized"}))

        tools_r = disp.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tool_names = [t["name"] for t in tools_r["result"]["tools"]]
        self.assertEqual(len(tool_names), 23)
        self.assertIn("fleet_next_targets", tool_names)
        self.assertIn("fleet_hygiene_snapshot", tool_names)
        self.assertIn("fleet_bus_publish", tool_names)

        # 2. prompts/list + prompts/get
        prompts_r = disp.handle_request({"jsonrpc": "2.0", "id": 3, "method": "prompts/list"})
        p_names = {p["name"] for p in prompts_r["result"]["prompts"]}
        self.assertTrue({"overseer", "overseer-antigravity", "solver-a", "solver-b", "solver-c"}.issubset(p_names))
        pg = disp.handle_request({"jsonrpc": "2.0", "id": 4, "method": "prompts/get", "params": {"name": "solver-a"}})
        self.assertIn("Solver `a`", pg["result"]["messages"][0]["content"]["text"])
        pg_ov = disp.handle_request({"jsonrpc": "2.0", "id": 5, "method": "prompts/get", "params": {"name": "overseer-antigravity"}})
        self.assertIn("antigravity", pg_ov["result"]["messages"][0]["content"]["text"])
        pg_err = disp.handle_request({"jsonrpc": "2.0", "id": 6, "method": "prompts/get", "params": {"name": "missing-prompt"}})
        self.assertIn("error", pg_err)

        # 3. resources/list (6 URIs) + resources/read across all 6 URIs (with secret redaction!)
        res_list = disp.handle_request({"jsonrpc": "2.0", "id": 7, "method": "resources/list"})
        uris = [r["uri"] for r in res_list["result"]["resources"]]
        self.assertEqual(len(uris), 6)
        self.assertEqual(
            set(uris),
            {
                "lts://docs/sop",
                "lts://docs/lean4-patterns",
                "lts://state/hygiene-snapshot",
                "lts://state/config-summary",
                "lts://state/rescue-queue",
                "lts://state/bus",
            },
        )
        host = HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0)
        with mock.patch("lts_fleet.overseer.probe_host", return_value=host):
            for idx, uri in enumerate(uris, start=10):
                rr = disp.handle_request({"jsonrpc": "2.0", "id": idx, "method": "resources/read", "params": {"uri": uri}})
                self.assertNotIn("error", rr, uri)
                txt = rr["result"]["contents"][0]["text"]
                self.assertTrue(len(txt) > 0, uri)
                if uri == "lts://state/config-summary":
                    self.assertNotIn("super-secret-value-123", txt)
                    self.assertIn("[REDACTED]", txt)

        # 4. tools/call across solver & overseer tools
        def _call_tool(name: str, arguments: dict) -> tuple[bool, dict]:
            resp = disp.handle_request(
                {"jsonrpc": "2.0", "id": f"t-{name}", "method": "tools/call", "params": {"name": name, "arguments": arguments}}
            )
            self.assertIn("result", resp, resp)
            res_obj = resp["result"]
            return bool(res_obj.get("isError")), json.loads(res_obj["content"][0]["text"])

        is_err, cl_out = _call_tool("fleet_claim", {"worker": "a", "problem_id": "mcp-p1", "ignore_race": True})
        self.assertFalse(is_err, cl_out)
        self.assertTrue(cl_out["ok"])

        # Partial proof rescue release + rescue list
        p_part = self.cfg.paths.worker_oma("a") / "proofs" / "mcp-p1.lean"
        p_part.write_text("import Mathlib\nlemma h_ok : True := trivial\ntheorem OMA.solution : True := by sorry\n", encoding="utf-8")
        is_err, rel_out = _call_tool("fleet_release", {"worker": "a", "problem_id": "mcp-p1", "rescue": True, "reason": "timeout"})
        self.assertFalse(is_err, rel_out)
        is_err, rlist_out = _call_tool("fleet_rescue_list", {})
        self.assertFalse(is_err, rlist_out)
        self.assertEqual(rlist_out["count"], 1)

        # Advisory -> inbox read -> inbox ack
        is_err, _ = _call_tool("fleet_overseer_post_advisory", {"worker": "a", "message": "Check lemma h_ok", "severity": "warn"})
        self.assertFalse(is_err)
        is_err, in_r = _call_tool("fleet_inbox_read", {"worker": "a", "unread_only": True})
        self.assertFalse(is_err)
        self.assertEqual(in_r["count"], 1)
        is_err, in_a = _call_tool("fleet_inbox_ack", {"worker": "a", "message_ids": [in_r["messages"][0]["id"]]})
        self.assertFalse(is_err)
        self.assertEqual(in_a["acked"], 1)

        # Cooldown set / status / clear
        is_err, _ = _call_tool("fleet_worker_cooldown", {"action": "set", "worker": "b", "seconds": 300, "reason": "quota"})
        self.assertFalse(is_err)
        is_err, cd_st = _call_tool("fleet_worker_cooldown", {"action": "status", "worker": "b"})
        self.assertFalse(is_err)
        self.assertIn("b", cd_st["cooling_worker_ids"])
        is_err, cd_cl = _call_tool("fleet_worker_cooldown", {"action": "clear", "worker": "b"})
        self.assertFalse(is_err)
        self.assertEqual(cd_cl["cleared"], 1)

        # Systematization ledger + neutral bus + external blocker + inline + spot-check + hygiene snapshot
        self.assertFalse(_call_tool("fleet_sys_nudge", {"category": "stale_lock", "worker": "a", "summary": "nudge 1"})[0])
        self.assertFalse(_call_tool("fleet_sys_fix", {"category": "stale_lock", "rung": 3, "files": ["lts_fleet/claims.py"], "smoke_test": "unittest ok", "propagated": True})[0])
        self.assertFalse(_call_tool("fleet_sys_harvest", {"source_worker": "a", "pattern": "fast_gcd", "rung": 2, "files": ["docs/LEAN4_PATTERNS.md"], "propagated": True})[0])
        is_err, sys_st = _call_tool("fleet_sys_status", {})
        self.assertFalse(is_err)
        self.assertEqual(sys_st["total_fixes"], 1)
        self.assertEqual(sys_st["total_harvests"], 1)

        self.assertFalse(_call_tool("fleet_bus_publish", {"source_harness": "codex", "event_type": "ADVISORY", "summary": "shared tip"})[0])
        is_err, bus_r = _call_tool("fleet_bus_read", {"limit": 10})
        self.assertFalse(is_err)
        self.assertGreaterEqual(bus_r["count"], 1)

        self.assertFalse(_call_tool("fleet_block_external", {"reason": "maintenance"})[0])
        self.assertTrue(self.cfg.paths.blocked_external_flag.is_file())
        self.assertFalse(_call_tool("fleet_unblock_external", {})[0])
        self.assertFalse(self.cfg.paths.blocked_external_flag.exists())

        red_p = self.ws / "inl_root.lean"
        hlp_p = self.ws / "inl_h1.lean"
        red_p.write_text("import Mathlib\ntheorem OMA.solution : True := helper_h1\n", encoding="utf-8")
        hlp_p.write_text("import Mathlib\nlemma helper_h1 : True := trivial\n", encoding="utf-8")
        is_err, inl_out = _call_tool("fleet_inline", {"root_id": "demo-r", "root_reduction_path": str(red_p), "helper_proof_paths": [str(hlp_p)]})
        self.assertFalse(is_err, inl_out)
        self.assertEqual(inl_out["helper_count"], 1)

        with mock.patch("lts_fleet.overseer.probe_host", return_value=host):
            self.assertFalse(_call_tool("fleet_hygiene_snapshot", {})[0])
            self.assertFalse(_call_tool("fleet_overseer_spot_check", {"worker": "a"})[0])

        # 5. run_mcp_stdio: NDJSON + Content-Length framing + notification + parse error resilience
        msg_init = json.dumps({"jsonrpc": "2.0", "id": 101, "method": "initialize", "params": {}})
        msg_ping = json.dumps({"jsonrpc": "2.0", "id": 102, "method": "ping"})
        msg_notif = json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})
        msg_tools = json.dumps({"jsonrpc": "2.0", "id": 103, "method": "tools/list"})
        framed_ping = f"Content-Length: {len(msg_ping.encode('utf-8'))}\r\n\r\n{msg_ping}"
        raw_in = (msg_init + "\n" + framed_ping + "\n" + msg_notif + "\n" + msg_tools + "\n{bad-json\n").encode("utf-8")
        in_bio = io.BytesIO(raw_in)
        out_bio = io.BytesIO()
        self.assertEqual(run_mcp_stdio(self.cfg, stdin=in_bio, stdout=out_bio), 0)
        out_lines = [json.loads(ln) for ln in out_bio.getvalue().decode("utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(out_lines), 4)
        self.assertEqual(out_lines[0]["id"], 101)
        self.assertEqual(out_lines[1]["id"], 102)
        self.assertEqual(out_lines[2]["id"], 103)
        self.assertEqual(len(out_lines[2]["result"]["tools"]), 23)
        self.assertEqual(out_lines[3]["error"]["code"], -32700)

        # 6. FleetMcpHttpServer loopback-only guard, /health, auth, Host/Origin checks & JSON-RPC POST
        with self.assertRaises(ValueError):
            FleetMcpHttpServer(("0.0.0.0", 0), self.cfg)

        srv = FleetMcpHttpServer(("127.0.0.1", 0), self.cfg, token="tok-secret-42")
        srv_th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        srv_th.start()

        def _stop_srv() -> None:
            srv.shutdown()
            srv.server_close()
            srv_th.join(timeout=3.0)

        self.addCleanup(_stop_srv)
        port = srv.bound_port

        def _req(method: str, path: str, body: bytes | None = None, headers: dict | None = None) -> tuple[int, bytes]:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request(method, path, body=body, headers=headers or {})
                resp = conn.getresponse()
                return resp.status, resp.read()
            finally:
                conn.close()

        st_h, body_h = _req("GET", "/health")
        self.assertEqual(st_h, 200)
        self.assertTrue(json.loads(body_h)["ok"])

        rpc_body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}).encode("utf-8")
        # Missing token -> 401
        self.assertEqual(_req("POST", "/mcp", body=rpc_body, headers={"Content-Type": "application/json"})[0], 401)
        # Invalid Host -> 403
        self.assertEqual(
            _req("POST", "/mcp", body=rpc_body, headers={"Host": "evil.example:9999", "X-LTS-Token": "tok-secret-42"})[0],
            403,
        )
        # Cross-origin -> 403
        self.assertEqual(
            _req("POST", "/mcp", body=rpc_body, headers={"Origin": "https://evil.example", "X-LTS-Token": "tok-secret-42"})[0],
            403,
        )
        # Valid token & loopback Host -> 200
        st_ok, body_ok = _req(
            "POST", "/mcp", body=rpc_body, headers={"Content-Type": "application/json", "X-LTS-Token": "tok-secret-42"}
        )
        self.assertEqual(st_ok, 200)
        self.assertEqual(json.loads(body_ok)["result"]["serverInfo"]["name"], "lefttosolve-fleet")
        # Notification -> 202
        notif_body = json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode("utf-8")
        st_n, _ = _req(
            "POST", "/mcp", body=notif_body, headers={"Content-Type": "application/json", "X-LTS-Token": "tok-secret-42"}
        )
        self.assertEqual(st_n, 202)

    # ---------- v0.4.0: Tier-1 harnesses, MCP registration, dispatch & v2 CLI subcommands ----------

    def test_tier1_harnesses_registration_dispatch_and_v2_cli_subcommands(self) -> None:
        # Configure multi-harness v2 pools (IDE + CLI)
        self.cfg.data["pools"] = [
            {
                "name": "pool_ag",
                "harness": "antigravity",
                "model": "default",
                "workers": 2,
                "worker_names": ["a", "b"],
                "tier": "roots_and_leaves",
            },
            {
                "name": "pool_cx",
                "harness": "codex",
                "model": "o3",
                "workers": 1,
                "worker_names": ["c"],
                "tier": "deep_and_rescue",
            },
        ]
        self.cfg.save()

        # 1. detect_installed_harnesses
        def _fake_which(name: str) -> str | None:
            return f"/usr/local/bin/{name}" if name in ("codex", "claude") else None

        with mock.patch("lts_fleet.harnesses.registry.shutil.which", side_effect=_fake_which):
            det = detect_installed_harnesses(self.cfg)
        self.assertEqual(len(det), 5)
        by_id = {d["id"]: d for d in det}
        self.assertTrue(by_id["codex"]["installed"])
        self.assertTrue(by_id["codex"]["configured_in_fleet"])
        self.assertTrue(by_id["claude-code"]["installed"])
        self.assertFalse(by_id["claude-code"]["configured_in_fleet"])
        self.assertTrue(by_id["antigravity"]["configured_in_fleet"])

        # 2. Idempotent JSON MCP registration preserving unrelated keys
        mcp_json = self.ws / ".mcp.json"
        mcp_json.write_text(
            json.dumps({"customKey": "keep", "mcpServers": {"other": {"command": "other-cli"}}}, indent=2) + "\n",
            encoding="utf-8",
        )
        j1 = register_harness_mcp(self.cfg, "claude-code", scope="workspace")
        self.assertTrue(j1["ok"] and j1["written"] and j1["changed"])
        self.assertTrue((self.ws / ".mcp.json.bak").is_file())
        parsed_j = json.loads(mcp_json.read_text(encoding="utf-8"))
        self.assertEqual(parsed_j["customKey"], "keep")
        self.assertIn("other", parsed_j["mcpServers"])
        self.assertIn("lefttosolve-fleet", parsed_j["mcpServers"])

        j2 = register_harness_mcp(self.cfg, "claude-code", scope="workspace")
        self.assertTrue(j2["ok"] and j2["already_registered"])
        self.assertFalse(j2["written"])
        self.assertFalse(j2["changed"])

        # 3. Idempotent Codex TOML MCP registration preserving comments, unrelated keys & sections
        codex_toml = self.ws / ".codex" / "config.toml"
        codex_toml.parent.mkdir(parents=True, exist_ok=True)
        codex_toml.write_text(
            '# User Codex settings\nmodel = "gpt-5"\n\n[mcp_servers.other]\ncommand = "other-mcp"\nargs = ["--ok"]\n',
            encoding="utf-8",
        )
        t1 = register_harness_mcp(self.cfg, "codex", scope="workspace")
        self.assertTrue(t1["ok"] and t1["written"] and t1["format"] == "toml")
        self.assertTrue((self.ws / ".codex" / "config.toml.bak").is_file())
        toml_txt = codex_toml.read_text(encoding="utf-8")
        self.assertIn("# User Codex settings", toml_txt)
        self.assertIn('model = "gpt-5"', toml_txt)
        self.assertIn("lefttosolve-fleet", toml_txt)
        if tomllib is not None:
            parsed_t = tomllib.loads(toml_txt)
            self.assertEqual(parsed_t["model"], "gpt-5")
            self.assertEqual(parsed_t["mcp_servers"]["other"]["command"], "other-mcp")
            self.assertIn("lefttosolve-fleet", parsed_t["mcp_servers"])

        t2 = register_harness_mcp(self.cfg, "codex", scope="workspace")
        self.assertTrue(t2["ok"] and t2["already_registered"])
        self.assertFalse(t2["written"])
        self.assertFalse(t2["changed"])

        # 4. build_worker_launch_bundle, start_pool_workers(dry_run=True), pool_runtime_status
        b_ag = build_worker_launch_bundle(self.cfg, "a")
        self.assertEqual(b_ag["mode"], "mcp_attached")
        self.assertEqual(b_ag["command"], [])
        self.assertEqual(b_ag["mcp_prompt_name"], "solver-a")

        with mock.patch("lts_fleet.harnesses.dispatch.shutil.which", side_effect=_fake_which):
            b_cx = build_worker_launch_bundle(self.cfg, "c")
            self.assertEqual(b_cx["mode"], "cli_dispatch")
            self.assertIn("exec", b_cx["command"])
            self.assertIn("o3", b_cx["command"])

            st_ag = start_pool_workers(self.cfg, "pool_ag", dry_run=True)
            self.assertTrue(st_ag["ok"])
            self.assertEqual(st_ag["mode"], "mcp_attached")

            st_cx = start_pool_workers(self.cfg, "pool_cx", dry_run=True)
            self.assertTrue(st_cx["ok"])
            self.assertEqual(st_cx["mode"], "cli_dispatch")
            self.assertTrue(st_cx["dry_run"])
            self.assertEqual(st_cx["workers"][0]["status"], "planned")

        ps = pool_runtime_status(self.cfg)
        self.assertEqual(ps["total_pools"], 2)
        self.assertEqual(ps["total_workers"], 3)
        self.assertEqual(ps["running_workers"], 0)

        # 5. CLI smoke calls across all v0.4.0 v2 subcommands
        def _run_cli(argv: list[str]) -> tuple[int, str, str]:
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = cli_main(["--config", str(self.cfg_path), *argv])
            return rc, out.getvalue(), err.getvalue()

        host = HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0)
        with mock.patch("lts_fleet.overseer.probe_host", return_value=host), \
             mock.patch("lts_fleet.overseer.check_live_race_status", return_value=({}, True, "")), \
             mock.patch("lts_fleet.hygiene._enumerate_processes", return_value=([], "")), \
             mock.patch("lts_fleet.harnesses.registry.shutil.which", side_effect=_fake_which):
            # hygiene --once --json
            rc, out, _ = _run_cli(["hygiene", "--once", "--json"])
            self.assertEqual(rc, 0)
            self.assertIn("hygiene", json.loads(out))

            # overseer check-config --json
            rc, out, _ = _run_cli(["overseer", "check-config", "--json"])
            self.assertEqual(rc, 0)
            cc = json.loads(out)
            self.assertTrue(cc["ok"])
            self.assertEqual(cc["schema_version"], 2)

            # overseer sys status --json
            rc, out, _ = _run_cli(["overseer", "sys", "status", "--json"])
            self.assertEqual(rc, 0)
            self.assertIn("total_nudges", json.loads(out))

            # overseer bus publish & read --json
            rc, out, _ = _run_cli(
                ["overseer", "bus", "publish", "--harness", "codex", "--type", "ADVISORY", "--summary", "cli smoke", "--json"]
            )
            self.assertEqual(rc, 0)
            rc, out, _ = _run_cli(["overseer", "bus", "read", "--json"])
            self.assertEqual(rc, 0)
            self.assertGreaterEqual(len(json.loads(out)), 1)

            # rescue list --json
            rc, out, _ = _run_cli(["rescue", "list", "--json"])
            self.assertEqual(rc, 0)
            self.assertIsInstance(json.loads(out), list)

            # harness detect --json
            rc, out, _ = _run_cli(["harness", "detect", "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(len(json.loads(out)), 5)

            # pool status --json
            rc, out, _ = _run_cli(["pool", "status", "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["total_pools"], 2)

            # block / unblock
            rc, out, _ = _run_cli(["block", "--reason", "infra maintenance", "--json"])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["halt_state"]["blocked_external"])
            rc, out, _ = _run_cli(["unblock", "--json"])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["removed"])
            self.assertFalse(json.loads(out)["halt_state"]["blocked_external"])

            # worker cooldown / cooldowns / clear-cooldown
            rc, out, _ = _run_cli(["worker", "cooldown", "--worker", "a", "--seconds", "600", "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["target"], "a")
            rc, out, _ = _run_cli(["worker", "cooldowns", "--json"])
            self.assertEqual(rc, 0)
            self.assertIn("a", json.loads(out)["cooling_worker_ids"])
            rc, out, _ = _run_cli(["worker", "clear-cooldown", "--worker", "a", "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["cleared"], 1)

            # inline
            red_f = self.ws / "cli_red.lean"
            hlp_f = self.ws / "cli_h1.lean"
            out_f = self.ws / "cli_inlined.lean"
            red_f.write_text("import Mathlib\ntheorem OMA.solution : True := helper_ok\n", encoding="utf-8")
            hlp_f.write_text("import Mathlib\nlemma helper_ok : True := trivial\n", encoding="utf-8")
            rc, out, _ = _run_cli(
                ["inline", "--root", "cli-demo", "--reduction", str(red_f), "--helpers", str(hlp_f), "--out", str(out_f), "--json"]
            )
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["ok"])
            self.assertTrue(out_f.is_file())

            # audit-statement (pass + block)
            good_s = self.ws / "good_cli_stmt.lean"
            good_s.write_text("import Mathlib\ntheorem good_cli (n : Nat) : n = n := by sorry\n", encoding="utf-8")
            rc, out, _ = _run_cli(["audit-statement", "good-cli", str(good_s), "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["severity"], "pass")

            bad_s = self.ws / "bad_cli_stmt.lean"
            bad_s.write_text("import Mathlib\ntheorem bad_cli : True := by sorry\n", encoding="utf-8")
            rc, out, _ = _run_cli(["audit-statement", "bad-cli", str(bad_s), "--json"])
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads(out)["severity"], "block")

    def test_mcp_harnesses_hygiene_and_submitter_security_hardening(self) -> None:
        """Regression checks for MCP workspace containment/redaction, PID verification, TOML merging, hygiene & submitter."""
        import copy as _copy
        from lts_fleet.harnesses.dispatch import _inspect_record_liveness, _is_protected_pid
        from lts_fleet.harnesses.registry import _merge_codex_toml
        from lts_fleet.hygiene import (
            _cmdline_in_workers_boundary,
            _worker_boundary_prefixes,
            sweep_worker_orphans,
        )
        from lts_fleet.mcp_server import FleetMcpDispatcher
        from lts_fleet.submitter import (
            _atomic_item_cache_key,
            _atomic_ticket_owner_is_alive,
            _collect_item_prereq_hashes,
        )

        # 1) MCP workspace escape rejection & secret/userinfo redaction & config immutability
        outside = self.ws.parent / "outside_escape_test.lean"
        outside.write_text("theorem t : True := trivial\n", encoding="utf-8")
        self.addCleanup(lambda: outside.unlink(missing_ok=True))

        cfg_data = _copy.deepcopy(self.cfg.data)
        cfg_data["backend"] = {
            "provider": "hybrid",
            "nodes": [
                {
                    "id": "n-ssh",
                    "transport": "ssh",
                    "host": "box.example.invalid",
                    "identity_file": "/secret/id_ed25519",
                },
                {
                    "id": "n-http",
                    "transport": "http",
                    "url": "https://user:supersecret@node.example.invalid:8780/v1",
                },
            ],
        }
        sec_cfg = FleetConfig(cfg_data, self.cfg.config_path)
        disp = FleetMcpDispatcher(sec_cfg)

        for tool, args in (
            ("fleet_compile", {"worker": "a", "file_path": str(outside)}),
            ("fleet_handoff", {"worker": "a", "problem_id": "mo-1", "proof_path": str(outside)}),
            ("fleet_release", {"worker": "a", "problem_id": "mo-1", "proof_path": str(outside), "rescue": True}),
            (
                "fleet_inline",
                {
                    "root_id": "mo-1",
                    "root_reduction_path": str(outside),
                    "helper_proof_paths": [],
                    "out_path": str(self.ws / "out.lean"),
                },
            ),
        ):
            resp = disp.handle_request(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}}
            )
            self.assertTrue(resp["result"]["isError"], f"{tool} must reject outside path")

        res_cfg = disp.handle_request(
            {"jsonrpc": "2.0", "id": 2, "method": "resources/read", "params": {"uri": "lts://state/config-summary"}}
        )
        cfg_text = res_cfg["result"]["contents"][0]["text"]
        self.assertNotIn("id_ed25519", cfg_text)
        self.assertNotIn("supersecret", cfg_text)
        parsed_summary = json.loads(cfg_text)
        self.assertTrue(all(n.get("has_auth") for n in parsed_summary["backend"]["nodes"]))

        # 2) Harness dispatch protected PIDs & empty proc_start refusal
        self.assertTrue(_is_protected_pid(0))
        self.assertTrue(_is_protected_pid(1))
        self.assertTrue(_is_protected_pid(os.getpid()))
        self.assertTrue(_is_protected_pid(os.getppid()))
        alive, verified, reason = _inspect_record_liveness(
            {"pid": os.getpid(), "proc_start": "", "boot_id": ""}
        )
        self.assertFalse(alive)
        self.assertFalse(verified)
        self.assertEqual(reason, "protected_pid")

        with mock.patch("lts_fleet.harnesses.dispatch.pid_is_alive", return_value=True), \
             mock.patch("lts_fleet.harnesses.dispatch.process_start_id", return_value="123456"):
            alive2, verified2, reason2 = _inspect_record_liveness(
                {"pid": 999999, "proc_start": "", "boot_id": ""}
            )
            self.assertTrue(alive2)
            self.assertFalse(verified2)
            self.assertEqual(reason2, "unverified_identity")

        # 3) Codex TOML merge with 4-quote multiline string & root inline table
        tricky_toml = 'note = """hello""""\nmcp_servers = { existing = { command = "echo" } }\n'
        merged_toml = _merge_codex_toml(
            tricky_toml,
            {"command": "lts-fleet", "args": ["mcp"], "env": {}},
            server_name="lts-fleet",
        )
        self.assertIn("existing", merged_toml)
        self.assertIn("lts-fleet", merged_toml)
        if sys.version_info >= (3, 11):
            import tomllib
            parsed_t = tomllib.loads(merged_toml)
            self.assertIn("existing", parsed_t["mcp_servers"])
            self.assertIn("lts-fleet", parsed_t["mcp_servers"])

        # 4) Hygiene boundary check & compile slot lock PID protection
        w_root = self.cfg.paths.workers_dir
        _, prefixes = _worker_boundary_prefixes(self.cfg)
        self.assertTrue(_cmdline_in_workers_boundary(f'lean "{w_root / "solver-a" / "f.lean"}"', prefixes))
        self.assertFalse(_cmdline_in_workers_boundary(f'lean "{str(w_root)}-evil/solver-a/f.lean"', prefixes))

        self.cfg.paths.slots_dir.mkdir(parents=True, exist_ok=True)
        slot_lock = self.cfg.paths.slots_dir / "slot_0.lock"
        slot_lock.write_text(json.dumps({"pid": 88888, "worker": "a"}), encoding="utf-8")
        fake_procs = [
            {
                "pid": 88888,
                "ppid": 1,
                "name": "lean",
                "cmdline": f'lean "{w_root / "solver-a" / "a.lean"}"',
                "rss_mb": 40000.0,
                "proc_start": "start-88888",
            }
        ]
        with mock.patch("lts_fleet.hygiene._enumerate_processes", return_value=(fake_procs, "")), \
             mock.patch("lts_fleet.hygiene.lock_owner_is_alive", return_value=True), \
             mock.patch("lts_fleet.hygiene.process_start_id", return_value="start-88888"), \
             mock.patch("lts_fleet.hygiene._terminate_verified_pid") as m_kill:
            res_sw = sweep_worker_orphans(self.cfg, enforce=True)
            self.assertEqual(res_sw["reaped"], [])
            m_kill.assert_not_called()

        # 5) Submitter cache invalidation on lean-toolchain & PermissionError ticket owner safety
        oma_d = self.cfg.paths.oma_root
        fc_d = self.cfg.paths.fc_root
        (oma_d / "proofs").mkdir(parents=True, exist_ok=True)
        (oma_d / "tools").mkdir(parents=True, exist_ok=True)
        fc_d.mkdir(parents=True, exist_ok=True)
        (fc_d / "lean-toolchain").write_text("leanprover/lean4:v4.16.0\n", encoding="utf-8")
        (oma_d / "tools" / "lint.py").write_text("# v1\n", encoding="utf-8")
        pf = oma_d / "proofs" / "mo-cache.lean"
        pf.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        pf_bytes = pf.read_bytes()

        k1 = _atomic_item_cache_key(
            "mo-cache",
            "proofs/mo-cache.lean",
            pf_bytes,
            _collect_item_prereq_hashes(oma_d, "mo-cache", fc_dir=fc_d, file_bytes=pf_bytes),
            [],
        )
        (fc_d / "lean-toolchain").write_text("leanprover/lean4:v4.17.0\n", encoding="utf-8")
        k2 = _atomic_item_cache_key(
            "mo-cache",
            "proofs/mo-cache.lean",
            pf_bytes,
            _collect_item_prereq_hashes(oma_d, "mo-cache", fc_dir=fc_d, file_bytes=pf_bytes),
            [],
        )
        self.assertNotEqual(k1, k2)

        (oma_d / "tools" / "lint.py").write_text("# v2\n", encoding="utf-8")
        k3 = _atomic_item_cache_key(
            "mo-cache",
            "proofs/mo-cache.lean",
            pf_bytes,
            _collect_item_prereq_hashes(oma_d, "mo-cache", fc_dir=fc_d, file_bytes=pf_bytes),
            [],
        )
        self.assertNotEqual(k2, k3)

        ticket = self.ws / f"00000000000000000001_{os.getpid()}_1.ticket"
        ticket.write_text("{}", encoding="utf-8")
        with mock.patch.object(Path, "read_text", side_effect=PermissionError("locked")):
            self.assertTrue(_atomic_ticket_owner_is_alive(ticket))

    def test_error_first_compile_auto_claim_parents_and_send_429_retry(self) -> None:
        """Error-first/tail-120 compile output, bidirectional atomic conflicts, auto parent locks, and LF-normalized 429 send retry."""
        from lts_fleet.lean_ops import compile_lean_file
        from lts_fleet.resources import ManagedProcResult
        from lts_fleet.submitter import (
            _compute_top_level_parents,
            _ensure_atomic_parent_locks,
            _find_foreign_claim_conflicts,
            _run_oma_send,
        )

        # 1) compile_lean_file surfaces hard errors FIRST and prints OUTPUT TAIL (last 120) instead of top 120
        w_oma = self.cfg.paths.worker_oma("a")
        w_fc = self.cfg.paths.worker_fc("a")
        w_scr = self.cfg.paths.worker_scratch("a")
        for d in (w_oma, w_fc, w_scr):
            d.mkdir(parents=True, exist_ok=True)
        scr_f = w_scr / "warn_heavy.lean"
        scr_f.write_text("theorem t : True := trivial\n", encoding="utf-8")

        warns = [f"warn_heavy.lean:{i}:1: warning: unused x{i}" for i in range(1, 151)]
        errs = ["warn_heavy.lean:180:2: error: unknown identifier 'missing_lemma'", "(kernel) failed"]
        fake_out = "\n".join(warns + errs)
        fake_res = CompileResult(
            exit_code=1,
            elapsed_sec=0.4,
            wait_sec=0.0,
            output=fake_out,
            diagnostics=warns + [errs[0]],
            backend_name="local",
        )
        fake_be = mock.Mock()
        fake_be.name = "local"
        fake_be.compile.return_value = fake_res

        buf = io.StringIO()
        with mock.patch("lts_fleet.lean_ops.load_backend", return_value=fake_be), \
             mock.patch("lts_fleet.lean_ops.ensure_fc_imports_built", return_value=0), \
             contextlib.redirect_stdout(buf):
            rc = compile_lean_file(self.cfg, "a", str(scr_f), ignore_race=True)
        self.assertEqual(rc, 1)
        out_txt = buf.getvalue()
        self.assertIn("ERRORS=2", out_txt)
        self.assertIn("--- ERROR SUMMARY (first 40 errors) ---", out_txt)
        self.assertIn("unknown identifier 'missing_lemma'", out_txt)
        self.assertIn("--- OUTPUT TAIL (last 120 of 152 lines) ---", out_txt)

        # 2) Top-level parent calculation & bidirectional descendant foreign-claim detection
        items = ["mo-50.R1", "mo-50.R1.H1", "mo-50.R1.H1.R1", "mo-50.R1.H1.R1.H1"]
        self.assertEqual(_compute_top_level_parents(items), ["mo-50"])

        # Foreign solver 'b' holds descendant mo-50.R1.H2 -> blocks 'a' submitting mo-50.R1, NOT mo-50.R1.H1.R1
        res_cl = claim_problem(self.cfg, "b", "mo-50.R1.H2", skip_remote_check=True)
        self.assertTrue(res_cl.ok)
        self.assertTrue(_find_foreign_claim_conflicts(self.cfg, "a", ["mo-50.R1", "mo-50.R1.H1"]))
        self.assertEqual(
            _find_foreign_claim_conflicts(self.cfg, "a", ["mo-50.R1.H1.R1", "mo-50.R1.H1.R1.H1"]),
            [],
        )

        # Auto-creating parent lock works for disjoint mo-51 and blocks if owned by another solver
        ok_p, created_p, err_p = _ensure_atomic_parent_locks(self.cfg, "a", ["mo-51.R1", "mo-51.R1.H1"])
        self.assertTrue(ok_p, err_p)
        self.assertEqual(created_p, ["mo-51"])
        self.assertTrue((self.cfg.paths.claims_dir / "mo-51.lock").is_file())
        ok_p2, _, err_p2 = _ensure_atomic_parent_locks(self.cfg, "b", ["mo-51.R1", "mo-51.R1.H1"])
        self.assertFalse(ok_p2)
        self.assertIn("FOREIGN_CLAIM_ABORT", err_p2)

        # 3) _run_oma_send retries transient HTTP 429 up to 3x while normalizing CRLF on sending.tsv
        sub_oma = self.cfg.paths.submitter_oma("submitter")
        sub_fc = self.cfg.paths.submitter_fc("submitter")
        (sub_oma / "tools").mkdir(parents=True, exist_ok=True)
        (sub_oma / "tools" / "oma.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        bdir = sub_oma / ".oma" / "batch"
        bdir.mkdir(parents=True, exist_ok=True)
        sending_tsv = bdir / "sending.tsv"
        sending_tsv.write_bytes(b"1700000000\tproofs/mo-51.lean\t" + b"a" * 40 + b"\tmo-51\tnone\r\n")

        self.cfg.data["submission"]["send_retry_backoff_sec"] = 0.0
        calls = {"n": 0, "saw_cr": []}

        def _fake_send_proc(cmd, **kwargs):
            if "fetch" in cmd:
                return ManagedProcResult(0, "", "")
            calls["n"] += 1
            raw_b = sending_tsv.read_bytes() if sending_tsv.is_file() else b""
            calls["saw_cr"].append(b"\r" in raw_b)
            if calls["n"] < 3:
                # Re-introduce CRLF to verify every retry strips it before invoking oma.sh send
                sending_tsv.write_bytes(raw_b.replace(b"\n", b"\r\n"))
                return ManagedProcResult(1, "", "HTTP 429 Too Many Requests")
            sending_tsv.unlink(missing_ok=True)
            return ManagedProcResult(0, "submitted ok", "")

        with mock.patch.object(FleetConfig, "resolve_bash", return_value="bash"), \
             mock.patch("lts_fleet.submitter.run_managed_subprocess", side_effect=_fake_send_proc):
            src_rc, src_out = _run_oma_send(self.cfg, sub_oma, sub_fc, watchdog_sec=30)
        self.assertEqual(src_rc, 0, src_out)
        self.assertEqual(calls["n"], 3)
        self.assertEqual(calls["saw_cr"], [False, False, False])


if __name__ == "__main__":
    unittest.main(verbosity=2)
