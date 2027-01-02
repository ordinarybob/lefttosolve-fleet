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
    "LTS_FLEET_ALLOW_PLUGINS",
    "LTS_FLEET_TRUSTED_PLUGIN_ROOTS",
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
        cfg2 = FleetConfig({"schema_version": 2, "workspace_dir": str(ws2), "github_handle": ""}, ws2 / "fleet.config.json")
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

        # Doctor skips untrusted custom plugin backend and fails on malformed non-plugin provider
        self.cfg.data["backend"] = {"provider": "bad.mod:Missing"}
        doc_out = io.StringIO()
        with mock.patch("lts_fleet.setup_init.probe_host", return_value=HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0)), \
             contextlib.redirect_stdout(doc_out):
            rc_doc = run_doctor(self.cfg)
        self.assertEqual(rc_doc, 1)
        self.assertIn("skipped during passive doctor check", doc_out.getvalue())
        self.assertIn("Refusing to load untrusted workspace plugin", doc_out.getvalue())

        self.cfg.data["backend"] = {"provider": "invalid_provider_no_colon"}
        doc_bad_out = io.StringIO()
        with mock.patch("lts_fleet.setup_init.probe_host", return_value=HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0)), \
             contextlib.redirect_stdout(doc_bad_out):
            rc_doc_bad = run_doctor(self.cfg)
        self.assertEqual(rc_doc_bad, 1)
        self.assertIn("failed to load", doc_bad_out.getvalue())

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
             mock.patch("lts_fleet.lean_ops.index_track_upstream_statement", return_value=True), \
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

            # Production file exceeding overseer.max_proof_bytes (schema min 1024) rejected cleanly
            self.cfg.data["overseer"]["max_proof_bytes"] = 1024
            big_p = w_oma / "proofs" / "p1.R1.H1.lean"
            big_p.write_text("theorem OMA.solution : True := trivial -- " + ("x" * 1050) + "\n", encoding="utf-8")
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
            # 1a. Untrusted custom backend plugin is refused by default (and legacy global bypass no longer trusts)
            rc_untrusted, out_untrusted, _ = _run_cli(["resources", "--json"])
            self.assertEqual(rc_untrusted, 0)
            self.assertIn("Refusing to load untrusted workspace plugin", json.loads(out_untrusted)["backend"])
            with mock.patch.dict(os.environ, {"LTS_FLEET_ALLOW_PLUGINS": "1"}):
                rc_legacy, out_legacy, _ = _run_cli(["resources", "--json"])
            self.assertEqual(rc_legacy, 0)
            self.assertIn("Refusing to load untrusted workspace plugin", json.loads(out_legacy)["backend"])

        with mock.patch.dict(os.environ, {"LTS_FLEET_TRUSTED_PLUGIN_ROOTS": str(self.cfg.paths.root)}), \
             mock.patch("lts_fleet.cli.probe_host", return_value=HostSnapshot("linux", 8, 32.0, 20.0, 12.0, 37.5)), \
             mock.patch("lts_fleet.overseer.probe_host", return_value=HostSnapshot("linux", 8, 32.0, 20.0, 12.0, 37.5)), \
             mock.patch("lts_fleet.setup_init.probe_host", return_value=HostSnapshot("linux", 8, 32.0, 20.0, 12.0, 37.5)):
            # 1b. resources --json includes backend when workspace plugins are trusted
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

        # >64 GiB workstations auto-scale past 10 workers cleanly (-j 1-first fills all 16 slots)
        host_128 = HostSnapshot("linux", 32, 128.0, 110.0, 18.0, 14.1)
        b128 = compute_budget("max", host=host_128)
        self.assertEqual(b128.max_concurrent_compiles, 16)
        self.assertGreater(b128.recommended_workers, 10)
        self.assertEqual(b128.recommended_submitters, 3)

        host_256 = HostSnapshot("linux", 64, 256.0, 220.0, 36.0, 14.1)
        b256 = compute_budget("max", host=host_256)
        self.assertEqual(b256.max_concurrent_compiles, 16)
        self.assertGreaterEqual(b256.recommended_workers, 32)

        # init --workers 14 --submitters 3 provisions 14 names, prints lease-free info, and generates ready prompts
        ws14 = self.ws / "ws14"
        ws14.mkdir()
        cfg14 = FleetConfig({"schema_version": 2, "workspace_dir": str(ws14), "github_handle": ""}, ws14 / "fleet.config.json")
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
             mock.patch("lts_fleet.setup_init.shutil.which", return_value="/usr/bin/bwrap"), \
             mock.patch("lts_fleet.setup_init._bwrap_is_usable", return_value=(True, "")):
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
        cfg_init = FleetConfig({"schema_version": 2, "workspace_dir": str(ws_init), "github_handle": ""}, ws_init / "fleet.config.json")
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
        cfg_ext = FleetConfig({"schema_version": 2, "workspace_dir": str(ws_ext), "github_handle": "testuser"}, ws_ext / "fleet.config.json")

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

    def test_remote_taken_unregistered_states_and_release_auto_archives_to_scratch(self) -> None:
        from lts_fleet.claims import check_remote_taken, release_problem
        from lts_fleet.rescue import create_rescue_bundle

        # 1. check_remote_taken blocks unregistered != None (4th+ splits) and flagged/refuted/reported states
        meta_cases = [
            ("unreg-root.R1.H1.R1.H1.R1.H1.R1.H1", {"unregistered": "4th split requires registration"}, True),
            ("state-flagged.R1.H1", {"state": "flagged"}, True),
            ("state-refuted.R1.H1", {"state": "refuted"}, True),
            ("state-reported.R1.H1", {"state": "reported"}, True),
            ("state-open.R1.H1", {"unregistered": None, "state": "open"}, False),
        ]
        for pid, meta_payload, should_block in meta_cases:
            with self.subTest(pid=pid, meta=meta_payload), \
                 mock.patch("lts_fleet.claims.check_local_upstream_merged", return_value=None), \
                 mock.patch("lts_fleet.claims.find_raced_cache", return_value=None), \
                 mock.patch("lts_fleet.claims.check_live_race_status", return_value=({}, True, "")), \
                 mock.patch("lts_fleet.claims.check_reported_solved_elsewhere", return_value=None), \
                 mock.patch("lts_fleet.claims.fetch_problem_meta", return_value=meta_payload):
                hit = check_remote_taken(self.cfg, pid)
                if should_block:
                    self.assertIsNotNone(hit, f"expected {pid} with {meta_payload} to be blocked")
                else:
                    self.assertIsNone(hit, f"expected {pid} with {meta_payload} to stay open, got {hit}")

        # 2. release_problem auto-archives untracked starter skeletons & preserved helper checkpoints into scratch/
        w_oma = self.cfg.paths.worker_oma("a")
        proofs_dir = w_oma / "proofs"
        proofs_dir.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "init"], cwd=w_oma, check=True, capture_output=True)

        skel_path = proofs_dir / "rel-skel.R1.H1.lean"
        skel_text = (
            "import OMAStatements.S_rel_skel\n"
            "import Mathlib\n\n"
            "theorem OMA.solution : type_of% @OMA.S_rel_skel.main := by\n"
            "  sorry\n"
        )
        skel_path.write_text(skel_text, encoding="utf-8")

        hlp_path = proofs_dir / "rel-hlp.R1.H1.lean"
        hlp_text = (
            "import Mathlib\n\n"
            "lemma helper_kept : True := trivial\n"
        )
        hlp_path.write_text(hlp_text, encoding="utf-8")

        indep_path = proofs_dir / "independent-edit.lean"
        indep_text = "theorem OMA.solution : True := trivial\n"
        indep_path.write_text(indep_text, encoding="utf-8")

        self.assertTrue(claim_problem(self.cfg, "a", "rel-skel.R1.H1", skip_remote_check=True).ok)
        self.assertTrue(release_problem(self.cfg, "a", "rel-skel.R1.H1", reason="pivot").ok)

        self.assertTrue(claim_problem(self.cfg, "a", "rel-hlp.R1.H1", skip_remote_check=True).ok)
        resc_res = create_rescue_bundle(self.cfg, "a", "rel-hlp.R1.H1", hlp_path, reason="timeout")
        self.assertTrue(resc_res["ok"], resc_res)
        self.assertTrue(release_problem(self.cfg, "a", "rel-hlp.R1.H1", reason="timeout").ok)

        scratch_files = [p for p in self.cfg.paths.worker_scratch("a").rglob("*.txt") if p.is_file()]
        self.assertFalse(skel_path.exists(), "starter skeleton should be archived out of proofs/")
        self.assertTrue(
            any("rel-skel.R1.H1" in p.name and "OMA.S_rel_skel.main" in p.read_text(encoding="utf-8") for p in scratch_files),
            f"starter skeleton missing from scratch/: {[str(p) for p in scratch_files]}",
        )
        self.assertFalse(hlp_path.exists(), "preserved helper checkpoint should be archived out of proofs/")
        self.assertTrue(
            any("rel-hlp.R1.H1" in p.name and "helper_kept" in p.read_text(encoding="utf-8") for p in scratch_files),
            f"helper checkpoint missing from scratch/: {[str(p) for p in scratch_files]}",
        )
        self.assertTrue(indep_path.is_file(), "independent edit must not be moved or deleted")
        self.assertEqual(indep_path.read_text(encoding="utf-8"), indep_text)

    def test_discover_true_last_leaf_and_root_priority_for_any_tier(self) -> None:
        from lts_fleet.rescue import create_rescue_bundle

        oma = self.cfg.paths.oma_root
        for sub in ("proofs", "reductions", "statements", "data", "data/settled_elsewhere"):
            (oma / sub).mkdir(parents=True, exist_ok=True)
        (oma / "data" / "catalog.json").write_text(
            json.dumps(
                {
                    "problems": [
                        {"id": "warm-root", "kind": "warmup", "difficulty": 10},
                    ]
                }
            ),
            encoding="utf-8",
        )
        (oma / "data" / "settled_elsewhere" / "settled.json").write_text(
            json.dumps({"entries": {"settled-root": {"status": "settled"}}}),
            encoding="utf-8",
        )
        for sid in ("warm-root", "settled-root", "comm-root"):
            (oma / "statements" / f"{sid}.lean").write_text(
                f"import Mathlib\ntheorem stmt_{sid.replace('-', '_')} (n : Nat) : n + 0 = n := by sorry\n",
                encoding="utf-8",
            )

        # True last leaf: 2 hyps, H1 proved, H2 unreduced and open
        (oma / "reductions" / "lastleaf.R1.lean").write_text(
            "def H1 : Prop := True\ndef H2 : Prop := ∃ n ≤ 10, n = 4\n",
            encoding="utf-8",
        )
        (oma / "proofs" / "lastleaf.R1.H1.lean").write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")

        # Not a true last leaf: H2 already has a child reduction
        (oma / "reductions" / "redleaf.R1.lean").write_text(
            "def H1 : Prop := True\ndef H2 : Prop := ∃ n ≤ 10, n = 5\n",
            encoding="utf-8",
        )
        (oma / "proofs" / "redleaf.R1.H1.lean").write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        (oma / "reductions" / "redleaf.R1.H2.R1.lean").write_text(
            "def H1 : Prop := True\ndef H2 : Prop := True\n",
            encoding="utf-8",
        )

        # Not a true last leaf: 2 hypotheses remain open
        (oma / "reductions" / "twoopen.R1.lean").write_text(
            "def H1 : Prop := True\ndef H2 : Prop := ∃ n ≤ 8, n = 1\ndef H3 : Prop := ∃ n ≤ 8, n = 2\n",
            encoding="utf-8",
        )
        (oma / "proofs" / "twoopen.R1.H1.lean").write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")

        refresh_queues_coordinated(self.cfg, kinds=("tree", "root"), max_depth=2, fetch_upstream=False)
        tq = json.loads(self.cfg.paths.tree_queue.read_text(encoding="utf-8"))
        rq = json.loads(self.cfg.paths.root_queue.read_text(encoding="utf-8"))
        t_by_rid = {it["rid"]: it for it in tq["items"]}

        self.assertIs(t_by_rid["lastleaf.R1"].get("true_last_leaf"), True)
        self.assertIs(t_by_rid["redleaf.R1"].get("true_last_leaf"), False)
        self.assertIs(t_by_rid["twoopen.R1"].get("true_last_leaf"), False)

        r_order = [it["id"] for it in rq["items"]]
        self.assertLess(r_order.index("warm-root"), r_order.index("comm-root"))
        self.assertLess(r_order.index("settled-root"), r_order.index("comm-root"))

        # In pool_tier == "any", helper-bearing rescues are ON by default (include_rescues=True)
        from lts_fleet.discover import save_fleet_strategy

        partial_p = self.ws / "any_tier_rescue.lean"
        partial_p.write_text(
            "import Mathlib\nlemma helper_ok : True := trivial\ntheorem OMA.solution : True := by sorry\n",
            encoding="utf-8",
        )
        self.assertTrue(create_rescue_bundle(self.cfg, "a", "any-resc.R1.H1", partial_p, reason="timeout")["ok"])
        out_with_resc = next_targets(self.cfg, worker="a", mode="tree", live_pending_check=False, unsharded=True)
        self.assertEqual(out_with_resc[0]["target"], "any-resc.R1.H1")

        # When Overseer explicitly disables include_rescues, rescues are excluded and lastleaf precedes twoopen
        save_fleet_strategy(self.cfg, {"include_rescues": False}, updated_by="overseer")
        out_no_resc = next_targets(self.cfg, worker="a", mode="tree", live_pending_check=False, unsharded=True)
        out_ids = [x["target"] for x in out_no_resc]
        self.assertNotIn("any-resc.R1.H1", out_ids)
        self.assertLess(out_ids.index("lastleaf.R1.H2"), out_ids.index("twoopen.R1.H2"))

    def test_hygiene_orphan_guard_enabled_runs_enforce_true(self) -> None:
        host = HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0)
        self.cfg.data["hygiene"]["orphan_guard_enabled"] = True
        with mock.patch("lts_fleet.overseer.probe_host", return_value=host), \
             mock.patch("lts_fleet.overseer.check_live_race_status", return_value=({}, True, "")), \
             mock.patch("lts_fleet.hygiene.sweep_worker_orphans", return_value={"ran": True, "enforce": True, "flagged": [], "reaped": []}) as m_sweep:
            run_hygiene_tick(self.cfg, state={}, force_all=True)
        m_sweep.assert_called_once()
        self.assertIs(m_sweep.call_args.kwargs.get("enforce"), True)

        self.cfg.data["hygiene"]["orphan_guard_enabled"] = False
        with mock.patch("lts_fleet.overseer.probe_host", return_value=host), \
             mock.patch("lts_fleet.overseer.check_live_race_status", return_value=({}, True, "")), \
             mock.patch("lts_fleet.hygiene.sweep_worker_orphans") as m_sweep_off:
            run_hygiene_tick(self.cfg, state={}, force_all=True)
        m_sweep_off.assert_not_called()

    # ---------- v0.4.0: submitter 8h (28800s) live cache, conflict guards, FIFO tickets & retries ----------

    def test_submitter_v2_live_sha256_cache_conflict_guards_fifo_and_retries(self) -> None:
        stub = _StubBackend(self.cfg)
        w_oma = self.cfg.paths.worker_oma("a")
        sub_oma = self.cfg.paths.submitter_oma("submitter")

        # 1. Live 8-hour (28800s) exact-SHA256 verification cache hit & TTL expiry
        self.assertEqual(VERIFY_CACHE_TTL_SEC, 28800)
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

        # Second identical live atomic bundle hits 8h (28800s) cache -> ZERO new backend.verify calls!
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

        # Expiry > 8 hours (28800s) unlinks stale cache entry and returns None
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

        # 2. BLOCKED_EXTERNAL active-clock freeze (vs active clock advancing while unblocked with live CLI workers)
        active_pool_status = {
            "pools": [
                {
                    "name": "default",
                    "mode": "cli_dispatch",
                    "workers": [{"worker": w, "running": True} for w in ("a", "b", "c")],
                }
            ]
        }
        run_audit(self.cfg, host=host, read_only=False, pool_status=active_pool_status)
        st_path = self.cfg.paths.overseer_state_file
        st_obj = json.loads(st_path.read_text(encoding="utf-8"))
        st_obj["last_tick_epoch"] = time.time() - 240.0
        st_obj["fleet_active_seconds_since_solve"] = 0.0
        st_path.write_text(json.dumps(st_obj), encoding="utf-8")
        unblk_rep = run_audit(self.cfg, host=host, read_only=False, pool_status=active_pool_status)
        active_before = float(unblk_rep["active_seconds_since_solve"])
        self.assertGreater(active_before, 200.0)

        block_external(self.cfg, "remote compile cluster offline")
        st_obj = json.loads(st_path.read_text(encoding="utf-8"))
        st_obj["last_tick_epoch"] = time.time() - 1800.0
        st_path.write_text(json.dumps(st_obj), encoding="utf-8")
        blk_rep = run_audit(self.cfg, host=host, read_only=False, pool_status=active_pool_status)
        self.assertAlmostEqual(float(blk_rep["active_seconds_since_solve"]), active_before, delta=1.0)
        self.assertTrue(all(w["state"] == "BLOCKED_EXTERNAL" for w in blk_rep["workers"]))
        self.assertFalse(any(f.startswith("IDLE_OR_STALLED") for w in blk_rep["workers"] for f in w["flags"]))
        unblock_external(self.cfg)

        # 3. compute_verified_solves_per_hour + THROUGHPUT_ASYMMETRY + WIN_HARVEST_DUE
        now = time.time()
        site_tsv = self.cfg.paths.submitter_oma("submitter") / ".oma" / "batch" / "site.tsv"
        site_lines = [
            *[f"{int(now - 900 + idx * 50)}\tsubmitter\tproofs/vel-a{idx}.lean\treceipt {100 + idx}" for idx in range(1, 7)],
            f"{int(now - 500)}\tsubmitter\tproofs/vel-b1.lean\treceipt 107",
            f"{int(now - 450)}\tsubmitter\tproofs/vel-c1.lean\treceipt 108",
            f"{int(now - 400)}\tsubmitter\tproofs/vel-rej.lean\trejected: identical_to_a_queued_receipt",
        ]
        site_tsv.write_text("\n".join(site_lines) + "\n", encoding="utf-8")
        res_lines = [
            *[json.dumps({"event": "submit_ok", "worker": "a", "problem": f"vel-a{idx}"}) for idx in range(1, 7)],
            json.dumps({"event": "submit_ok", "worker": "b", "problem": "vel-b1"}),
            json.dumps({"event": "submit_ok", "worker": "c", "problem": "vel-c1"}),
        ]
        self.cfg.paths.handoff_results.write_text("\n".join(res_lines) + "\n", encoding="utf-8")
        # Duplicate submit_ok events must still deduplicate with accepted site.tsv rows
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

        # Window 2: advance past the 20m bucket and log 2 more compile failures without editing burn.lean
        st_obj = json.loads(st_path.read_text(encoding="utf-8"))
        if "b" in st_obj.get("workers", {}):
            st_obj["workers"]["b"]["last_win_fail_epoch"] = time.time() - 1500.0
            st_path.write_text(json.dumps(st_obj), encoding="utf-8")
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

        # Plant a production soundness violation, an in-progress staged sorry draft (must NOT alert), & a dead-PID stranded batch lock
        bad_proof = self.cfg.paths.worker_oma("a") / "proofs" / "bad_ax.lean"
        bad_proof.write_text("axiom fake : False\ntheorem OMA.solution : False := fake\n", encoding="utf-8")
        draft_sorry = self.cfg.paths.worker_oma("a") / "proofs" / "draft_sorry.lean"
        draft_sorry.write_text("theorem OMA.solution : True := by sorry\n", encoding="utf-8")
        stmt_dir = self.cfg.paths.worker_oma("a") / "statements"
        stmt_dir.mkdir(parents=True, exist_ok=True)
        stmt_file = stmt_dir / "upstream_stmt.lean"
        stmt_file.write_text("theorem stmt_goal : True := by sorry\n", encoding="utf-8")
        tools_dir = self.cfg.paths.worker_oma("a") / "tools"
        tools_dir.mkdir(parents=True, exist_ok=True)
        (tools_dir / "lint.py").write_text("print('stub')\n", encoding="utf-8")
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
        self.assertEqual(snap["hygiene"]["soundness_alerts"][0]["file"], "proofs/bad_ax.lean")
        self.assertTrue(snap["hygiene"]["soundness_alerts"][0]["nudged"])
        self.assertEqual(len(read_inbox(self.cfg, "a", unread_only=True)), 1)

        # run_spot_check must NOT run upstream lint.py on read-only statements/*.lean
        from lts_fleet.overseer import run_spot_check

        lint_called_on: list[str] = []
        with mock.patch("lts_fleet.overseer.run_upstream_lint", side_effect=lambda _c, _o, fp: (lint_called_on.append(fp.name) or 0, "")):
            run_spot_check(self.cfg, recent_minutes=45, worker="a")
        self.assertNotIn("upstream_stmt.lean", lint_called_on)
        self.assertIn("bad_ax.lean", lint_called_on)

        loaded = read_hygiene_snapshot(self.cfg, max_age_sec=120.0)
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded["hygiene"]["soundness_checked"], 2)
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
            {"pid": 50001, "ppid": 99999999, "rss_mb": 512.0, "cmdline": f"lean {in_ws_a}", "proc_start": "start-50001"},
            {"pid": 50002, "ppid": os.getpid(), "rss_mb": 20000.0, "cmdline": f"lean {in_ws_b}", "proc_start": "start-50002"},
            {"pid": 50004, "ppid": 99999999, "rss_mb": 512.0, "cmdline": f"lean {in_ws_a}"},
            {"pid": 50003, "ppid": 99999999, "rss_mb": 30000.0, "cmdline": f"lean {outside_ws}", "proc_start": "start-50003"},
            {"pid": os.getpid(), "ppid": 99999999, "rss_mb": 30000.0, "cmdline": f"python {in_ws_a}", "proc_start": f"start-{os.getpid()}"},
        ]
        with mock.patch("lts_fleet.hygiene._enumerate_processes", return_value=(fake_procs, "")), \
             mock.patch("lts_fleet.hygiene.pid_is_alive", side_effect=lambda p, **kw: p == os.getpid()), \
             mock.patch("lts_fleet.hygiene._terminate_verified_pid", return_value=True) as m_term, \
             mock.patch("lts_fleet.hygiene.process_start_id", side_effect=lambda p: f"start-{p}"):
            rep_ro = sweep_worker_orphans(self.cfg, enforce=False)
            self.assertEqual({f["pid"] for f in rep_ro["flagged"]}, {50001, 50002, 50004})
            self.assertEqual(rep_ro["reaped"], [])
            m_term.assert_not_called()

            rep_enf = sweep_worker_orphans(self.cfg, enforce=True)
            self.assertEqual({f["pid"] for f in rep_enf["flagged"]}, {50001, 50002, 50004})
            self.assertEqual({f["pid"] for f in rep_enf["reaped"]}, {50001, 50002})
            self.assertNotIn(50004, {f["pid"] for f in rep_enf["reaped"]})
            killed_pids = {c.args[0] for c in m_term.call_args_list}
            self.assertEqual(killed_pids, {50001, 50002})
            self.assertNotIn(50004, killed_pids)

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

        rec_untrusted = check_external_blocker_recovery(self.cfg, state={})
        self.assertTrue(rec_untrusted["active"])
        self.assertIsNone(rec_untrusted["probe_rc"])

        with mock.patch.dict(os.environ, {"LTS_FLEET_ALLOW_PLUGINS": "1"}), \
             contextlib.redirect_stderr(io.StringIO()):
            rec_legacy = check_external_blocker_recovery(self.cfg, state={})
        self.assertTrue(rec_legacy["active"])
        self.assertIsNone(rec_legacy["probe_rc"])

        blk_state: dict = {}
        with mock.patch.dict(os.environ, {"LTS_FLEET_TRUSTED_PLUGIN_ROOTS": str(self.cfg.paths.root)}):
            rec1 = check_external_blocker_recovery(self.cfg, state=blk_state)
        self.assertTrue(rec1["active"])
        self.assertEqual(rec1["probe_rc"], 0)
        self.assertEqual(
            set(rec1["published"]),
            {"EXTERNAL_BLOCKER_RECOVERED", "EXTERNAL_DEPENDENCY_CHANGED", "EXTERNAL_BLOCKER_RECHECK_DUE"},
        )
        bus_evs = read_bus_events(self.cfg, limit=20)
        self.assertTrue({"EXTERNAL_BLOCKER_RECOVERED", "EXTERNAL_DEPENDENCY_CHANGED", "EXTERNAL_BLOCKER_RECHECK_DUE"}.issubset({e["event_type"] for e in bus_evs}))

        # Immediate re-check deduplicates already-published advisories
        with mock.patch.dict(os.environ, {"LTS_FLEET_TRUSTED_PLUGIN_ROOTS": str(self.cfg.paths.root)}):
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
        self.assertEqual(len(tool_names), 35)
        self.assertIn("fleet_wedge_action", tool_names)
        self.assertIn("fleet_worker_restart", tool_names)
        self.assertIn("fleet_submitter_bounce", tool_names)
        self.assertIn("fleet_safety_triggers", tool_names)
        self.assertIn("fleet_next_targets", tool_names)
        self.assertIn("fleet_overseer_strategy_get", tool_names)
        self.assertIn("fleet_overseer_strategy_set", tool_names)
        self.assertIn("fleet_hygiene_snapshot", tool_names)
        self.assertIn("fleet_reap_insights", tool_names)
        self.assertIn("fleet_bus_publish", tool_names)
        for v050_tool in (
            "fleet_armada_status",
            "fleet_exec_search",
            "fleet_lsp_query",
            "fleet_findings_list",
            "fleet_findings_report",
        ):
            self.assertIn(v050_tool, tool_names)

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

        # 3. resources/list (7 URIs) + resources/read across all 7 URIs (with secret redaction!)
        res_list = disp.handle_request({"jsonrpc": "2.0", "id": 7, "method": "resources/list"})
        uris = [r["uri"] for r in res_list["result"]["resources"]]
        self.assertEqual(len(uris), 7)
        self.assertEqual(
            set(uris),
            {
                "lts://docs/sop",
                "lts://docs/lean4-patterns",
                "lts://docs/anti-patterns",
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

        inl_dir = self.cfg.paths.worker_scratch("a")
        inl_dir.mkdir(parents=True, exist_ok=True)
        red_p = inl_dir / "inl_root.lean"
        hlp_p = inl_dir / "inl_h1.lean"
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
        raw_out = out_bio.getvalue()
        out_lines: list[dict[str, Any]] = []
        pos = 0
        while pos < len(raw_out):
            if raw_out[pos : pos + 16].lower().startswith(b"content-length:"):
                hdr_end = raw_out.index(b"\r\n\r\n", pos)
                cl_val = int(raw_out[pos:hdr_end].split(b":", 1)[1].strip())
                body_start = hdr_end + 4
                out_lines.append(json.loads(raw_out[body_start : body_start + cl_val].decode("utf-8")))
                pos = body_start + cl_val
            else:
                nl = raw_out.find(b"\n", pos)
                line = raw_out[pos:] if nl < 0 else raw_out[pos:nl]
                pos = len(raw_out) if nl < 0 else nl + 1
                if line.strip():
                    out_lines.append(json.loads(line.decode("utf-8")))
        self.assertEqual(len(out_lines), 4)
        self.assertEqual(out_lines[0]["id"], 101)
        self.assertEqual(out_lines[1]["id"], 102)
        self.assertEqual(out_lines[2]["id"], 103)
        self.assertEqual(len(out_lines[2]["result"]["tools"]), 35)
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

        # 1b. Detect agy CLI + config-backed Codex (~/.codex/config.toml) without false-positiving gemini-cli
        fake_home = Path(self._tmp.name) / "fake_home"
        (fake_home / ".gemini" / "antigravity").mkdir(parents=True)
        (fake_home / ".codex").mkdir(parents=True)
        (fake_home / ".codex" / "config.toml").write_text('model = "gpt-5"\n', encoding="utf-8")
        with (
            mock.patch("lts_fleet.harnesses.registry.Path.home", return_value=fake_home),
            mock.patch(
                "lts_fleet.harnesses.registry.shutil.which",
                side_effect=lambda name: "/usr/local/bin/agy" if name == "agy" else None,
            ),
            mock.patch.dict(os.environ, {"LOCALAPPDATA": str(fake_home / "empty_local"), "APPDATA": str(fake_home / "empty_roam")}),
        ):
            det2 = {d["id"]: d for d in detect_installed_harnesses(self.cfg)}
        self.assertTrue(det2["antigravity"]["installed"])
        self.assertEqual(det2["antigravity"]["cli_binary"], "/usr/local/bin/agy")
        self.assertTrue(det2["codex"]["installed"])
        self.assertFalse(det2["gemini-cli"]["installed"])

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
        def _fake_which_dispatch(name: str) -> str | None:
            return f"/usr/local/bin/{name}" if name in ("agy", "codex", "claude") else None

        with mock.patch("lts_fleet.harnesses.dispatch.shutil.which", side_effect=_fake_which_dispatch):
            b_ag = build_worker_launch_bundle(self.cfg, "a")
            self.assertEqual(b_ag["mode"], "cli_dispatch")
            self.assertEqual(b_ag["command"][0], "/usr/local/bin/agy")
            for tok in ("-p", "--output-format", "stream-json", "--dangerously-skip-permissions", "--disable-slash-commands", "--no-server", "--print-timeout", "0"):
                self.assertIn(tok, b_ag["command"])
            self.assertEqual(b_ag["mcp_prompt_name"], "solver-a")

            b_cx = build_worker_launch_bundle(self.cfg, "c")
            self.assertEqual(b_cx["mode"], "cli_dispatch")
            self.assertIn("exec", b_cx["command"])
            self.assertIn("o3", b_cx["command"])

            st_ag = start_pool_workers(self.cfg, "pool_ag", dry_run=True)
            self.assertTrue(st_ag["ok"])
            self.assertEqual(st_ag["mode"], "cli_dispatch")
            self.assertTrue(st_ag["dry_run"])
            self.assertEqual(st_ag["workers"][0]["status"], "planned")

            st_cx = start_pool_workers(self.cfg, "pool_cx", dry_run=True)
            self.assertTrue(st_cx["ok"])
            self.assertEqual(st_cx["mode"], "cli_dispatch")
            self.assertTrue(st_cx["dry_run"])
            self.assertEqual(st_cx["workers"][0]["status"], "planned")

        # Verify generic-mcp remains manual mcp_attached
        saved_pools = list(self.cfg.data["pools"])
        try:
            self.cfg.data["pools"] = [
                {
                    "name": "pool_mcp",
                    "harness": "generic-mcp",
                    "model": "default",
                    "workers": 1,
                    "worker_names": ["m"],
                    "tier": "any",
                }
            ]
            b_mcp = build_worker_launch_bundle(self.cfg, "m")
            self.assertEqual(b_mcp["mode"], "mcp_attached")
            self.assertEqual(b_mcp["command"], [])
            st_mcp = start_pool_workers(self.cfg, "pool_mcp", dry_run=True)
            self.assertTrue(st_mcp["ok"])
            self.assertEqual(st_mcp["mode"], "mcp_attached")
        finally:
            self.cfg.data["pools"] = saved_pools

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

        # Foreign solver 'b' holds disjoint sibling leaf mo-50.R1.H2 on the same branch -> must NOT abort 'a'
        res_cl = claim_problem(self.cfg, "b", "mo-50.R1.H2", skip_remote_check=True)
        self.assertTrue(res_cl.ok)
        self.assertEqual(
            _find_foreign_claim_conflicts(self.cfg, "a", ["mo-50.R1", "mo-50.R1.H1"]),
            [],
        )
        self.assertEqual(
            _find_foreign_claim_conflicts(self.cfg, "a", ["mo-50.R1.H1.R1", "mo-50.R1.H1.R1.H1"]),
            [],
        )
        # Competing reduction branch mo-50c.R2.H1 held by 'c' MUST conflict with 'a' submitting mo-50c.R1
        res_cl2 = claim_problem(self.cfg, "c", "mo-50c.R2.H1", skip_remote_check=True)
        self.assertTrue(res_cl2.ok, res_cl2.message)
        self.assertTrue(_find_foreign_claim_conflicts(self.cfg, "a", ["mo-50c.R1", "mo-50c.R1.H1"]))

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
            if "fetch" in cmd or "rev-parse" in cmd:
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

    def test_github_upfront_git_auth_env_and_atomic_clone_429_retry(self) -> None:
        """Upfront GitHub HTTPS auth via GIT_CONFIG_* env and bounded retry on HTTP 429 clones."""
        import base64
        from lts_fleet.http_util import resolve_github_git_env
        from lts_fleet.setup_init import _atomic_clone

        # 1) Preserves pre-existing GIT_CONFIG_* entries and scopes header strictly to https://github.com/
        base = {
            "GH_TOKEN": "sample-unit-token-123",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "core.longpaths",
            "GIT_CONFIG_VALUE_0": "true",
        }
        env = resolve_github_git_env(self.cfg, base_env=base)
        self.assertEqual(env["GIT_TERMINAL_PROMPT"], "0")
        self.assertEqual(env["GIT_HTTP_LOW_SPEED_LIMIT"], "1")
        self.assertEqual(env["GIT_HTTP_LOW_SPEED_TIME"], "60")
        self.assertEqual(env["GIT_CONFIG_COUNT"], "2")
        self.assertEqual(env["GIT_CONFIG_KEY_0"], "core.longpaths")
        self.assertEqual(env["GIT_CONFIG_KEY_1"], "http.https://github.com/.extraHeader")
        expected_b64 = base64.b64encode(b"x-access-token:sample-unit-token-123").decode("ascii")
        self.assertEqual(env["GIT_CONFIG_VALUE_1"], f"Authorization: Basic {expected_b64}")

        # Idempotent if already set
        env2 = resolve_github_git_env(self.cfg, base_env=env)
        self.assertEqual(env2["GIT_CONFIG_COUNT"], "2")

        # 2) _atomic_clone retries transient HTTP 429 and succeeds on attempt 2
        dst = self.ws / "cloned_repo"
        seen: list[dict] = []
        logs: list[str] = []

        def _fake_streamed(cmd, *, env=None, **_kw):
            seen.append({"cmd": list(cmd), "env": dict(env or {})})
            if len(seen) == 1:
                raise subprocess.CalledProcessError(
                    128,
                    cmd,
                    output="error: RPC failed; HTTP 429 curl 22 The requested URL returned error: 429",
                )
            tmp_dir = Path(cmd[-1])
            tmp_dir.mkdir(parents=True, exist_ok=True)
            (tmp_dir / ".git").mkdir(exist_ok=True)
            return 0

        with mock.patch("lts_fleet.setup_init._run_maybe_streamed", side_effect=_fake_streamed), \
             mock.patch("lts_fleet.setup_init._configure_git_repo_win"), \
             mock.patch("lts_fleet.setup_init.time.sleep") as m_sleep:
            _atomic_clone(
                "git",
                ["--filter=blob:none", "https://github.com/lefttosolve2/open-math-agents.git"],
                dst,
                env=env,
                log_cb=logs.append,
            )
        self.assertEqual(len(seen), 2)
        self.assertTrue((dst / ".git").is_dir())
        m_sleep.assert_called_once_with(20.0)
        self.assertTrue(any("retrying" in ln.lower() for ln in logs))
        self.assertEqual(seen[0]["env"].get("GIT_CONFIG_KEY_1"), "http.https://github.com/.extraHeader")

        # 2b) Transient stall/network error uses shorter network backoff (3.0s)
        dst_stall = self.ws / "cloned_stall"
        seen_stall: list[int] = []

        def _fake_stall(cmd, **_kw):
            seen_stall.append(1)
            if len(seen_stall) == 1:
                raise subprocess.CalledProcessError(
                    128,
                    cmd,
                    output="error: RPC failed; curl 28 Operation too slow. Less than 1 bytes/sec transferred",
                )
            tmp_dir = Path(cmd[-1])
            tmp_dir.mkdir(parents=True, exist_ok=True)
            (tmp_dir / ".git").mkdir(exist_ok=True)
            return 0

        with mock.patch("lts_fleet.setup_init._run_maybe_streamed", side_effect=_fake_stall), \
             mock.patch("lts_fleet.setup_init._configure_git_repo_win"), \
             mock.patch("lts_fleet.setup_init.time.sleep") as m_sleep_net:
            _atomic_clone("git", ["https://github.com/example/stall.git"], dst_stall, env=env)
        self.assertEqual(len(seen_stall), 2)
        m_sleep_net.assert_called_once_with(3.0)

        # 3) Non-transient clone error fails immediately without sleeping
        dst2 = self.ws / "bad_repo"

        def _fail_perm(cmd, **_kw):
            raise subprocess.CalledProcessError(128, cmd, output="fatal: repository not found")

        with mock.patch("lts_fleet.setup_init._run_maybe_streamed", side_effect=_fail_perm), \
             mock.patch("lts_fleet.setup_init.time.sleep") as m_sleep2:
            with self.assertRaises(subprocess.CalledProcessError):
                _atomic_clone("git", ["https://github.com/example/missing.git"], dst2, env=env)
        m_sleep2.assert_not_called()

    def test_recover_interrupted_workspace_and_repair_cli(self) -> None:
        """Passive recovery, live lock respect, lossless config/repo repair, user-work protection, and repair CLI."""
        from lts_fleet.setup_init import _create_dir_link, _rmtree_safe, recover_interrupted_workspace

        self.cfg.save()
        bak_path = self.cfg.config_path.with_suffix(".json.bak")
        bak_bytes = self.cfg.config_path.read_bytes()
        bak_path.write_bytes(bak_bytes)

        # (a) Passive sweep cleans dead lock, orphaned temp/staging dirs, stale git lock, and dangling link
        pid = os.getpid()
        lock_file = self.cfg.paths.claims_dir / ".provision.lock"
        lock_file.parent.mkdir(parents=True, exist_ok=True)
        lock_file.write_text(
            json.dumps({"pid": pid, "boot_id": "dead-boot-never-match", "proc_start": "dead-start"}),
            encoding="utf-8",
        )
        old_ts = time.time() - 2400.0
        dead_pid = 9999999
        root_tmp = self.ws / f".open-math-agents.clone.{dead_pid}.tmp"
        staging_tmp = self.cfg.paths.workers_dir / f"_staging_solver-a.{dead_pid}"
        bwrap_tmp = self.cfg.paths.workers_dir / "a" / f".open-math-agents.bwrap.{dead_pid}.tmp"
        pkg_tmp = self.cfg.paths.fc_root / ".lake" / f".packages.{dead_pid}.tmp"
        for td in (root_tmp, staging_tmp, bwrap_tmp, pkg_tmp):
            td.mkdir(parents=True, exist_ok=True)
            (td / "leftover.txt").write_text("partial", encoding="utf-8")
            os.utime(td, (old_ts, old_ts))

        oma_git = self.cfg.paths.oma_root / ".git"
        oma_git.mkdir(parents=True, exist_ok=True)
        stale_idx_lock = oma_git / "index.lock"
        stale_idx_lock.write_text("", encoding="utf-8")
        os.utime(stale_idx_lock, (old_ts, old_ts))

        shared_mathlib = self.cfg.paths.fc_root / ".lake" / "packages" / "mathlib"
        shared_mathlib.mkdir(parents=True, exist_ok=True)
        dead_link_target = self.ws / "_dead_pkg_target"
        dead_link_target.mkdir(parents=True, exist_ok=True)
        worker_pkgs = self.cfg.paths.workers_dir / "a" / "formal-conjectures" / ".lake" / "packages"
        worker_pkgs.parent.mkdir(parents=True, exist_ok=True)
        _create_dir_link(worker_pkgs, dead_link_target)
        _rmtree_safe(dead_link_target)

        # (b) Live provision lock causes passive sweep to skip without touching anything
        live_lock = self.cfg.paths.claims_dir / ".provision.lock"
        live_payload = {
            "pid": pid,
            "boot_id": host_boot_id(),
            "proc_start": process_start_id(pid),
        }
        live_lock.write_text(json.dumps(live_payload), encoding="utf-8")
        rep_live = recover_interrupted_workspace(self.cfg)
        self.assertTrue(rep_live["skipped"])
        self.assertEqual(rep_live["reason"], "provision_in_progress")
        self.assertTrue(root_tmp.exists())
        self.assertTrue(stale_idx_lock.exists())

        # Replace with dead lock and verify passive sweep cleans & fixes everything
        live_lock.write_text(
            json.dumps({"pid": pid, "boot_id": "dead-boot-never-match", "proc_start": "dead-start"}),
            encoding="utf-8",
        )
        rep_passive = recover_interrupted_workspace(self.cfg)
        self.assertTrue(rep_passive["ok"], rep_passive)
        self.assertFalse(rep_passive["skipped"])
        self.assertFalse(lock_file.exists())
        self.assertFalse(root_tmp.exists())
        self.assertFalse(staging_tmp.exists())
        self.assertFalse(bwrap_tmp.exists())
        self.assertFalse(pkg_tmp.exists())
        self.assertFalse(stale_idx_lock.exists())
        self.assertTrue((worker_pkgs / "mathlib").is_dir())

        # (c) Explicit repair: lossless corrupt config restore, in-place git repair, empty broken dir removal,
        # and preservation of broken open-math-agents holding user work (proof or queue.tsv)
        self.cfg.config_path.write_text("{corrupt-json", encoding="utf-8")

        # Build a real minimal git repo for root open-math-agents, commit tools/oma.sh, then delete it
        oma_real = self.cfg.paths.oma_root
        _rmtree_safe(oma_real)
        oma_real.mkdir(parents=True, exist_ok=True)
        git_bin = self.cfg.tool_bin("git_bin", ("git",))
        self.assertIsNotNone(git_bin)
        env_git = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.invalid",
        }
        subprocess.run([git_bin, "-C", str(oma_real), "init", "-q"], check=True, env=env_git)
        (oma_real / "tools").mkdir(parents=True, exist_ok=True)
        (oma_real / "tools" / "oma.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        subprocess.run([git_bin, "-C", str(oma_real), "add", "tools/oma.sh"], check=True, env=env_git)
        subprocess.run([git_bin, "-C", str(oma_real), "commit", "-q", "-m", "init"], check=True, env=env_git)
        (oma_real / "tools" / "oma.sh").unlink()

        # Unfixable empty broken formal-conjectures dir (broken .git marker only) -> removed
        fc_broken = self.cfg.paths.fc_root
        _rmtree_safe(fc_broken)
        (fc_broken / ".git").mkdir(parents=True, exist_ok=True)

        # Broken worker OMA dirs containing local proof / queued batch -> MUST be preserved in manual_review
        wb_oma = self.cfg.paths.workers_dir / "b" / "open-math-agents"
        (wb_oma / "proofs").mkdir(parents=True, exist_ok=True)
        (wb_oma / "proofs" / "p1.lean").write_text("theorem p1 : True := trivial\n", encoding="utf-8")
        wc_oma = self.cfg.paths.workers_dir / "c" / "open-math-agents"
        (wc_oma / ".oma" / "batch").mkdir(parents=True, exist_ok=True)
        (wc_oma / ".oma" / "batch" / "queue.tsv").write_text("proofs/p2.lean\tabc123\n", encoding="utf-8")

        rep_full = recover_interrupted_workspace(
            self.cfg,
            repair_corrupt_config=True,
            include_broken_repos=True,
        )
        self.assertTrue(rep_full["ok"], rep_full)
        self.assertEqual(self.cfg.config_path.read_bytes(), bak_bytes)
        self.assertTrue(list(self.ws.glob("fleet.config.json.corrupt.*")))
        self.assertTrue((oma_real / "tools" / "oma.sh").is_file())
        self.assertFalse(fc_broken.exists())
        self.assertTrue((wb_oma / "proofs" / "p1.lean").is_file())
        self.assertTrue((wc_oma / ".oma" / "batch" / "queue.tsv").is_file())
        review_blob = "\n".join(rep_full["manual_review"])
        self.assertIn("workers/b/open-math-agents", review_blob)
        self.assertIn("workers/c/open-math-agents", review_blob)

        # Non-git formal-conjectures dir holding user files -> MUST be preserved in manual_review
        fc_broken.mkdir(parents=True, exist_ok=True)
        (fc_broken / "user_notes.txt").write_text("keep me", encoding="utf-8")
        rep_fc_user = recover_interrupted_workspace(self.cfg, include_broken_repos=True)
        self.assertTrue(rep_fc_user["ok"], rep_fc_user)
        self.assertTrue((fc_broken / "user_notes.txt").is_file())
        self.assertIn("formal-conjectures", "\n".join(rep_fc_user["manual_review"]))

        # (d) CLI smoke test: `lts-fleet --config <cfg> repair --dry-run --json`
        dry_tmp = self.ws / f".formal-conjectures.clone.{dead_pid}.tmp"
        dry_tmp.mkdir(parents=True, exist_ok=True)
        os.utime(dry_tmp, (old_ts, old_ts))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli_main(["--config", str(self.cfg.config_path), "repair", "--dry-run", "--json"])
        self.assertEqual(rc, 0)
        cli_rep = json.loads(out.getvalue())
        self.assertTrue(cli_rep["ok"])
        self.assertTrue(cli_rep["dry_run"])
        self.assertTrue(any(dry_tmp.name in item for item in cli_rep["cleaned"]))
        self.assertTrue(dry_tmp.exists())

    def test_lightweight_clone_sparse_retry_pack_cleanup_and_seed_ref(self) -> None:
        """Verify shallow blobless clones, streamed/retried sparse-checkout without statements/reductions, tmp_pack_* cleanup, and ref seeding."""
        from lts_fleet.setup_init import (
            _configure_sparse_oma,
            _ensure_oma_remotes_and_upstream,
            _rmtree_safe,
            provision_workspace,
            recover_interrupted_workspace,
        )

        # 1) _configure_sparse_oma defaults to tools/data, adds content only when include_root_content=True,
        # passes auth env + cancel_event + proc_hook, and retries transient errors (Operation too slow + HTTP 429)
        fake_repo = self.ws / "sparse_repo"
        fake_repo.mkdir(parents=True, exist_ok=True)
        seen_calls: list[dict] = []
        cancel_ev = threading.Event()
        hook_fn = lambda _p: None

        def _fake_sparse_run(cmd, *, env=None, cancel_event=None, proc_hook=None, **_kw):
            seen_calls.append(
                {
                    "cmd": list(cmd),
                    "env": dict(env or {}),
                    "cancel_event": cancel_event,
                    "proc_hook": proc_hook,
                }
            )
            if len(seen_calls) == 1:
                raise subprocess.CalledProcessError(128, cmd, output="curl 28 Operation too slow")
            if len(seen_calls) == 2:
                raise subprocess.CalledProcessError(128, cmd, output="error: RPC failed; HTTP 429")
            return 0

        with mock.patch.dict(os.environ, {"GH_TOKEN": "sample-sparse-tok-456"}), \
             mock.patch("lts_fleet.setup_init._run_maybe_streamed", side_effect=_fake_sparse_run), \
             mock.patch.object(cancel_ev, "wait", return_value=False) as m_wait:
            _configure_sparse_oma(
                "git",
                fake_repo,
                do_checkout=False,
                cfg=self.cfg,
                cancel_event=cancel_ev,
                proc_hook=hook_fn,
            )
            _configure_sparse_oma(
                "git",
                fake_repo,
                include_root_content=True,
                do_checkout=True,
                cfg=self.cfg,
                cancel_event=cancel_ev,
                proc_hook=hook_fn,
            )

        self.assertEqual(len(seen_calls), 5)
        cmd1 = seen_calls[0]["cmd"]
        cmd4 = seen_calls[3]["cmd"]
        cmd5 = seen_calls[4]["cmd"]
        self.assertIn("--no-cone", cmd1)
        self.assertIn("/tools/", cmd1)
        self.assertIn("/data/catalog.json", cmd1)
        self.assertNotIn("/content/open_review.json", cmd1)
        self.assertIn("/content/open_review.json", cmd4)
        self.assertIn("/data/settled_elsewhere/", cmd4)
        self.assertEqual(cmd5[-4:], ["checkout", "--progress", "--force", "HEAD"])
        for c in seen_calls:
            self.assertNotIn("/statements/", c["cmd"])
            self.assertNotIn("/reductions/", c["cmd"])
            self.assertNotIn("/data/statements.json", c["cmd"])
            self.assertNotIn("/data/fc_files.json.gz", c["cmd"])
            self.assertNotIn("/content/community_review.json", c["cmd"])
            self.assertEqual(c["env"].get("GIT_HTTP_LOW_SPEED_LIMIT"), "1")
            self.assertEqual(c["env"].get("GIT_HTTP_LOW_SPEED_TIME"), "60")
            self.assertIn("http.https://github.com/.extraHeader", c["env"].values())
            self.assertIs(c["cancel_event"], cancel_ev)
            self.assertIs(c["proc_hook"], hook_fn)
        self.assertEqual([c.kwargs.get("timeout") for c in m_wait.call_args_list], [3.0, 45.0])

        # 2) recover_interrupted_workspace removes orphaned tmp_pack_* files and runs _configure_sparse_oma BEFORE checkout --force HEAD
        oma_dir = self.cfg.paths.oma_root
        _rmtree_safe(oma_dir)
        oma_dir.mkdir(parents=True, exist_ok=True)
        git_bin = self.cfg.tool_bin("git_bin", ("git",))
        self.assertIsNotNone(git_bin)
        env_git = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.invalid",
        }
        subprocess.run([git_bin, "-C", str(oma_dir), "init", "-q"], check=True, env=env_git)
        (oma_dir / "tools").mkdir(parents=True, exist_ok=True)
        (oma_dir / "tools" / "oma.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        subprocess.run([git_bin, "-C", str(oma_dir), "add", "tools/oma.sh"], check=True, env=env_git)
        subprocess.run([git_bin, "-C", str(oma_dir), "commit", "-q", "-m", "init"], check=True, env=env_git)
        (oma_dir / "tools" / "oma.sh").unlink()
        pack_dir = oma_dir / ".git" / "objects" / "pack"
        pack_dir.mkdir(parents=True, exist_ok=True)
        tmp_pack = pack_dir / "tmp_pack_ITLojE"
        tmp_pack.write_bytes(b"")
        import stat
        old_pack_ts = time.time() - 2400.0
        os.utime(tmp_pack, (old_pack_ts, old_pack_ts))
        os.chmod(str(tmp_pack), stat.S_IREAD)

        order_log: list[tuple[str, list[str]]] = []

        def _track_sparse(_gb, _repo, **kw):
            order_log.append((
                "sparse",
                [
                    str(kw.get("include_content_dirs")),
                    str(kw.get("include_root_content")),
                    str(kw.get("do_checkout")),
                ],
            ))
            (oma_dir / "tools").mkdir(parents=True, exist_ok=True)
            (oma_dir / "tools" / "oma.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")

        with mock.patch("lts_fleet.setup_init._configure_sparse_oma", side_effect=_track_sparse):
            rep = recover_interrupted_workspace(self.cfg, include_broken_repos=True)
        self.assertTrue(rep["ok"], rep)
        self.assertFalse(tmp_pack.exists())
        self.assertEqual(order_log, [("sparse", ["False", "True", "True"])])

        # 3) _ensure_oma_remotes_and_upstream(..., skip_fetch_if_seeded=True) seeds refs/remotes/upstream/main from HEAD without network fetch
        head_sha = subprocess.check_output(
            [git_bin, "-C", str(oma_dir), "rev-parse", "HEAD"], text=True, encoding="utf-8"
        ).strip()
        with mock.patch("lts_fleet.setup_init._fetch_upstream_main_locked", side_effect=AssertionError("must not fetch")):
            _ensure_oma_remotes_and_upstream(
                git_bin,
                oma_dir,
                "lefttosolve2",
                None,
                cfg=self.cfg,
                skip_fetch_if_seeded=True,
                log_cb=lambda _m: None,
            )
        seeded_sha = subprocess.check_output(
            [git_bin, "-C", str(oma_dir), "rev-parse", "refs/remotes/upstream/main"], text=True, encoding="utf-8"
        ).strip()
        self.assertEqual(seeded_sha, head_sha)

        # 4) provision_workspace uses shallow blobless clones and does NOT pass statements/reductions to _configure_sparse_oma
        ws_prov = self.ws / "prov_light_ws"
        ws_prov.mkdir(parents=True, exist_ok=True)
        cfg_prov = FleetConfig(
            {
                "schema_version": 2,
                "github_handle": "alice",
                "workspace_dir": str(ws_prov),
                "pools": [{"name": "default", "harness": "antigravity", "workers": 1, "worker_names": ["a"]}],
                "submission": {"mode": "pr", "submitters": 1},
            },
            ws_prov / "fleet.config.json",
        )
        clone_calls: list[tuple[str, list[str]]] = []
        sparse_calls: list[dict] = []
        seed_flags: list[bool] = []

        def _fake_atomic(_gb, args, dst, **_kw):
            clone_calls.append((Path(dst).name, list(args)))
            Path(dst).mkdir(parents=True, exist_ok=True)
            (Path(dst) / ".git").mkdir(exist_ok=True)
            if Path(dst).name == "open-math-agents":
                (Path(dst) / "tools").mkdir(exist_ok=True)
                (Path(dst) / "tools" / "oma.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
            else:
                (Path(dst) / "lakefile.toml").write_text("name = 'fc'\n", encoding="utf-8")
                (Path(dst) / "lean-toolchain").write_text("leanprover/lean4:v4.20.0\n", encoding="utf-8")

        def _fake_sparse_prov(_gb, _repo, **kw):
            sparse_calls.append(dict(kw))

        def _fake_remotes(*_a, **kw):
            seed_flags.append(bool(kw.get("skip_fetch_if_seeded")))

        with mock.patch("lts_fleet.setup_init._atomic_clone", side_effect=_fake_atomic), \
             mock.patch("lts_fleet.setup_init._configure_sparse_oma", side_effect=_fake_sparse_prov), \
             mock.patch("lts_fleet.setup_init._ensure_oma_remotes_and_upstream", side_effect=_fake_remotes), \
             mock.patch("lts_fleet.setup_init._provision_worktree"), \
             mock.patch("lts_fleet.setup_init._read_pinned_fc_commit", return_value=""):
            res = provision_workspace(cfg_prov, skip_clone=False, skip_cache=True, log_cb=lambda _m: None)

        self.assertTrue(res["ok"], res)
        oma_clone = next(args for name, args in clone_calls if name == "open-math-agents")
        fc_clone = next(args for name, args in clone_calls if name == "formal-conjectures")
        self.assertEqual(
            oma_clone[:10],
            ["--depth", "1", "--filter=blob:none", "--no-checkout", "--single-branch", "--branch", "main", "--no-tags", "--progress", oma_clone[9]],
        )
        self.assertEqual(
            fc_clone[:7],
            ["--depth", "1", "--filter=blob:none", "--no-checkout", "--single-branch", "--no-tags", "--progress"],
        )
        self.assertEqual(len(sparse_calls), 1)
        self.assertFalse(sparse_calls[0].get("include_content_dirs"))
        self.assertTrue(sparse_calls[0].get("include_root_content"))
        self.assertEqual(seed_flags, [True])

    def test_parallel_lake_manifest_prefetch_cache_stamp_and_429_fork_fallback(self) -> None:
        """Verify parallel shallow lake-manifest prefetch, cache commit stamp, 429 fork fallback, and partial pkg cleanup."""
        from lts_fleet.setup_init import (
            _atomic_clone,
            _mathlib_cache_is_warm,
            _prefetch_lake_manifest_packages,
            recover_interrupted_workspace,
        )

        git_bin = self.cfg.tool_bin("git_bin", ("git",))
        self.assertIsNotNone(git_bin)
        env_git = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.invalid",
        }

        def _make_pkg_repo(repo_name: str) -> tuple[str, str]:
            rdir = self.ws / f"_src_{repo_name}"
            rdir.mkdir(parents=True, exist_ok=True)
            subprocess.run([git_bin, "-C", str(rdir), "init", "-q"], check=True, env=env_git)
            subprocess.run([git_bin, "-C", str(rdir), "config", "uploadpack.allowReachableSHA1InWant", "true"], check=True, env=env_git)
            (rdir / "README.md").write_text(f"# {repo_name}\n", encoding="utf-8")
            (rdir / "lakefile.toml").write_text(f'name = "{repo_name}"\n', encoding="utf-8")
            subprocess.run([git_bin, "-C", str(rdir), "add", "README.md", "lakefile.toml"], check=True, env=env_git)
            subprocess.run([git_bin, "-C", str(rdir), "commit", "-q", "-m", "init"], check=True, env=env_git)
            sha = subprocess.check_output(
                [git_bin, "-C", str(rdir), "rev-parse", "HEAD"], text=True, encoding="utf-8"
            ).strip()
            return rdir.resolve().as_uri(), sha

        url_a, rev_a = _make_pkg_repo("pkg_a")
        url_b, rev_b = _make_pkg_repo("pkg_b")
        https_a = "https://example.invalid/pkg_a.git"
        https_b = "https://example.invalid/pkg_b.git"
        url_map = {https_a: url_a, https_b: url_b}

        fc_root = self.cfg.paths.fc_root
        fc_root.mkdir(parents=True, exist_ok=True)
        (fc_root / ".git").mkdir(parents=True, exist_ok=True)
        (fc_root / "lakefile.toml").write_text('name = "fc"\n', encoding="utf-8")
        (fc_root / "lake-manifest.json").write_text(
            json.dumps(
                {
                    "version": "1.2.0",
                    "packagesDir": ".lake/packages",
                    "packages": [
                        {"type": "git", "name": "pkg_a", "url": https_a, "rev": rev_a, "inputRev": "main"},
                        {"type": "git", "name": "pkg_b", "url": https_b, "rev": rev_b, "inputRev": "main"},
                    ],
                }
            ),
            encoding="utf-8",
        )

        # Plant an aborted 0-byte mathlib clone (only .git inside) + .pkg.*.tmp dir -> recover cleans both
        aborted_mathlib = fc_root / ".lake" / "packages" / "mathlib"
        (aborted_mathlib / ".git").mkdir(parents=True, exist_ok=True)
        stale_pkg_tmp = fc_root / ".lake" / "packages" / ".pkg.stale.9999999.tmp"
        stale_pkg_tmp.mkdir(parents=True, exist_ok=True)
        with mock.patch("lts_fleet.setup_init.pid_is_alive", return_value=False):
            rep = recover_interrupted_workspace(self.cfg, include_broken_repos=True)
        self.assertTrue(rep["ok"], rep)
        self.assertFalse(aborted_mathlib.exists())
        self.assertFalse(stale_pkg_tmp.exists())

        # Parallel prefetch clones both packages at depth 1 to exact pinned rev, enforcing HTTPS-only protocol flags
        real_sub_run = subprocess.run
        real_popen = subprocess.Popen
        observed_fetch_checks: list[tuple[list[str], str]] = []

        def _rewrite_cmd_and_env(cmd, kwargs):
            if not isinstance(cmd, (list, tuple)):
                return cmd
            if "fetch" in cmd:
                env_arg = kwargs.get("env") or {}
                observed_fetch_checks.append((list(cmd), str(env_arg.get("GIT_ALLOW_PROTOCOL", ""))))
                self.assertEqual(env_arg.get("GIT_ALLOW_PROTOCOL"), "https")
                self.assertIn("protocol.ext.allow=never", cmd)
                self.assertIn("protocol.file.allow=never", cmd)
                new_env = dict(env_arg)
                new_env["GIT_ALLOW_PROTOCOL"] = "file"
                kwargs["env"] = new_env
                return [
                    "protocol.file.allow=always" if c == "protocol.file.allow=never" else url_map.get(c, c)
                    for c in cmd
                ]
            return [url_map.get(c, c) for c in cmd]

        def _rewrite_run(cmd, *args, **kwargs):
            return real_sub_run(_rewrite_cmd_and_env(cmd, kwargs), *args, **kwargs)

        def _rewrite_popen(cmd, *args, **kwargs):
            return real_popen(_rewrite_cmd_and_env(cmd, kwargs), *args, **kwargs)

        stage_events: list[tuple[str, str, str]] = []
        with mock.patch("lts_fleet.setup_init.subprocess.run", side_effect=_rewrite_run), \
             mock.patch("lts_fleet.setup_init.subprocess.Popen", side_effect=_rewrite_popen):
            res1 = _prefetch_lake_manifest_packages(
                self.cfg,
                fc_root,
                git_bin,
                max_workers=2,
                log_cb=lambda _m: None,
                stage_cb=lambda sid, st, det, _el: stage_events.append((sid, st, det)),
            )
        self.assertGreaterEqual(len(observed_fetch_checks), 2)
        self.assertTrue(res1["ok"], res1)
        self.assertEqual(res1["fetched"], 2)
        self.assertEqual(res1["skipped"], 0)
        self.assertTrue(stage_events)
        for nm, rev in (("pkg_a", rev_a), ("pkg_b", rev_b)):
            pdir = fc_root / ".lake" / "packages" / nm
            head = subprocess.check_output(
                [git_bin, "-C", str(pdir), "rev-parse", "HEAD"], text=True, encoding="utf-8"
            ).strip()
            self.assertEqual(head, rev)
            self.assertTrue((pdir / "README.md").is_file())

        # Second call fast-skips both ready packages
        with mock.patch("lts_fleet.setup_init.subprocess.run", side_effect=_rewrite_run), \
             mock.patch("lts_fleet.setup_init.subprocess.Popen", side_effect=_rewrite_popen):
            res2 = _prefetch_lake_manifest_packages(self.cfg, fc_root, git_bin, max_workers=2, log_cb=lambda _m: None)
        self.assertEqual(res2["fetched"], 0)
        self.assertEqual(res2["skipped"], 2)

        # Cache commit stamp check
        self.assertFalse(_mathlib_cache_is_warm(fc_root, rev_a))
        stamp = fc_root / ".lake" / ".lts_cache_commit"
        stamp.parent.mkdir(parents=True, exist_ok=True)
        stamp.write_text(rev_a + "\n", encoding="utf-8")
        self.assertFalse(_mathlib_cache_is_warm(fc_root, rev_a))  # no .olean yet
        olean = fc_root / ".lake" / "packages" / "mathlib" / ".lake" / "build" / "lib" / "lean" / "Mathlib.olean"
        olean.parent.mkdir(parents=True, exist_ok=True)
        olean.write_bytes(b"olean")
        self.assertTrue(_mathlib_cache_is_warm(fc_root, rev_a))
        self.assertFalse(_mathlib_cache_is_warm(fc_root, "0" * 40))

        # _atomic_clone rotates to fallback URL on HTTP 429, drops missing fallback immediately, and retries primary
        dst_fb = self.ws / "cloned_fb"
        seen_urls: list[str] = []
        sync_called: list[str] = []

        def _fake_fb_clone(cmd, **_kw):
            url = cmd[-2]
            seen_urls.append(url)
            if len(seen_urls) == 1:
                raise subprocess.CalledProcessError(128, cmd, output="error: RPC failed; HTTP 429")
            if url.endswith("/fork.git"):
                raise subprocess.CalledProcessError(128, cmd, output="fatal: repository not found")
            tmp_dir = Path(cmd[-1])
            tmp_dir.mkdir(parents=True, exist_ok=True)
            (tmp_dir / ".git").mkdir(exist_ok=True)
            return 0

        with mock.patch("lts_fleet.setup_init._run_maybe_streamed", side_effect=_fake_fb_clone), \
             mock.patch("lts_fleet.setup_init._configure_git_repo_win"), \
             mock.patch("lts_fleet.setup_init.time.sleep") as m_sleep_fb:
            _atomic_clone(
                "git",
                ["--depth", "1", "https://github.com/upstream/oma.git"],
                dst_fb,
                env={"GIT_TERMINAL_PROMPT": "0"},
                fallback_urls=("https://github.com/user/fork.git",),
                on_rate_limit_fallback=sync_called.append,
            )
        self.assertEqual(
            seen_urls,
            [
                "https://github.com/upstream/oma.git",
                "https://github.com/user/fork.git",
                "https://github.com/upstream/oma.git",
            ],
        )
        self.assertEqual(sync_called, ["https://github.com/user/fork.git"])
        m_sleep_fb.assert_not_called()
        self.assertTrue((dst_fb / ".git").is_dir())

    def test_sparse_lock_cleanup_nondestructive_repair_and_429_five_attempts(self) -> None:
        """Verify sparse-checkout/config lock detection, non-destructive repo repair, and 5-attempt 429 budget."""
        from lts_fleet.setup_init import (
            _atomic_clone,
            _clear_stale_git_locks,
            _find_stale_git_locks,
            _rmtree_safe,
            recover_interrupted_workspace,
        )

        # 1) _find_stale_git_locks & _clear_stale_git_locks detect and remove stale sparse-checkout.lock & config.lock
        oma_dir = self.cfg.paths.oma_root
        _rmtree_safe(oma_dir)
        oma_dir.mkdir(parents=True, exist_ok=True)
        git_bin = self.cfg.tool_bin("git_bin", ("git",))
        self.assertIsNotNone(git_bin)
        env_git = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.invalid",
        }
        subprocess.run([git_bin, "-C", str(oma_dir), "init", "-q"], check=True, env=env_git)
        (oma_dir / "tools").mkdir(parents=True, exist_ok=True)
        (oma_dir / "tools" / "oma.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        subprocess.run([git_bin, "-C", str(oma_dir), "add", "tools/oma.sh"], check=True, env=env_git)
        subprocess.run([git_bin, "-C", str(oma_dir), "commit", "-q", "-m", "init"], check=True, env=env_git)
        (oma_dir / "tools" / "oma.sh").unlink()

        sparse_lock = oma_dir / ".git" / "info" / "sparse-checkout.lock"
        config_lock = oma_dir / ".git" / "config.lock"
        sparse_lock.parent.mkdir(parents=True, exist_ok=True)
        sparse_lock.write_text("", encoding="utf-8")
        config_lock.write_text("", encoding="utf-8")
        # Pid-less locks enforce a minimum staleness floor (600s): 120s is spared, 1800s+ is cleared.
        young_ts = time.time() - 120.0
        os.utime(sparse_lock, (young_ts, young_ts))
        os.utime(config_lock, (young_ts, young_ts))
        self.assertEqual(_clear_stale_git_locks(oma_dir, max_age_sec=60.0), [])
        old_ts = time.time() - 1900.0
        os.utime(sparse_lock, (old_ts, old_ts))
        os.utime(config_lock, (old_ts, old_ts))

        found_names = {p.name for p in _find_stale_git_locks(oma_dir, max_age_sec=60.0)}
        self.assertIn("sparse-checkout.lock", found_names)
        self.assertIn("config.lock", found_names)
        cleared = _clear_stale_git_locks(oma_dir, max_age_sec=60.0)
        self.assertTrue(any("sparse-checkout.lock" in c for c in cleared), cleared)
        self.assertTrue(any("config.lock" in c for c in cleared), cleared)
        self.assertFalse(sparse_lock.exists())
        self.assertFalse(config_lock.exists())

        # 2) Valid .git repo MUST be preserved (never deleted) when _configure_sparse_oma raises during repair
        with mock.patch(
            "lts_fleet.setup_init._configure_sparse_oma",
            side_effect=subprocess.CalledProcessError(128, ["git"], output="sparse-checkout.lock: File exists"),
        ):
            rep = recover_interrupted_workspace(self.cfg, include_broken_repos=True)
        self.assertFalse(rep["ok"])
        self.assertTrue((oma_dir / ".git").is_dir(), "Valid .git repo must NEVER be deleted on repair failure")
        self.assertTrue(any("In-place repair failed" in e for e in rep["errors"]), rep["errors"])
        self.assertTrue(any("Kept valid" in m for m in rep["manual_review"]), rep["manual_review"])

        # 3) _atomic_clone survives 3 consecutive HTTP 429s and succeeds on attempt 4 with [20, 45, 60] backoffs
        dst_429 = self.ws / "cloned_429_four"
        seen_429 = {"n": 0}

        def _fake_429(cmd, **_kw):
            seen_429["n"] += 1
            if seen_429["n"] <= 3:
                raise subprocess.CalledProcessError(128, cmd, output="error: RPC failed; HTTP 429 curl 22")
            tmp_dir = Path(cmd[-1])
            tmp_dir.mkdir(parents=True, exist_ok=True)
            (tmp_dir / ".git").mkdir(exist_ok=True)
            return 0

        with mock.patch("lts_fleet.setup_init._run_maybe_streamed", side_effect=_fake_429), \
             mock.patch("lts_fleet.setup_init._configure_git_repo_win"), \
             mock.patch("lts_fleet.setup_init.time.sleep") as m_sleep_429:
            _atomic_clone("git", ["https://github.com/example/rate.git"], dst_429, env={"GIT_TERMINAL_PROMPT": "0"})
        self.assertEqual(seen_429["n"], 4)
        self.assertTrue((dst_429 / ".git").is_dir())
        self.assertEqual([c.args[0] for c in m_sleep_429.call_args_list], [20.0, 45.0, 60.0])

        # 3b) Non-rate-limit transient network errors still cap at max_attempts=3
        dst_net = self.ws / "cloned_net_cap"
        seen_net = {"n": 0}

        def _fake_net_fail(cmd, **_kw):
            seen_net["n"] += 1
            raise subprocess.CalledProcessError(128, cmd, output="error: RPC failed; curl 28 Operation too slow")

        with mock.patch("lts_fleet.setup_init._run_maybe_streamed", side_effect=_fake_net_fail), \
             mock.patch("lts_fleet.setup_init.time.sleep") as m_sleep_net:
            with self.assertRaises(subprocess.CalledProcessError):
                _atomic_clone("git", ["https://github.com/example/net.git"], dst_net, env={"GIT_TERMINAL_PROMPT": "0"})
        self.assertEqual(seen_net["n"], 3)
        self.assertEqual([c.args[0] for c in m_sleep_net.call_args_list], [3.0, 8.0])

    def test_shallow_fetch_guards_timeout_doctor_and_worktree_commondir(self) -> None:
        """Verify shallow --depth=1 fetch guards, hard subprocess timeouts, HEAD seeding, and doctor oma_shallow=ok."""
        from lts_fleet.discover import _sync_upstream_and_metadata
        from lts_fleet.setup_init import (
            _ensure_oma_remotes_and_upstream,
            _fetch_upstream_main_locked,
            _repo_is_shallow,
            _rmtree_safe,
            _run_maybe_streamed,
            collect_doctor_report,
        )
        from lts_fleet.submitter import _run_oma_send

        # 1) _run_maybe_streamed enforces timeout_sec: check=False -> 124, check=True -> TimeoutExpired
        sleep_cmd = [sys.executable, "-c", "import time; time.sleep(10)"]
        logs_to: list[str] = []
        t0 = time.monotonic()
        rc_to = _run_maybe_streamed(sleep_cmd, check=False, log_cb=logs_to.append, timeout_sec=0.25)
        self.assertEqual(rc_to, 124)
        self.assertLess(time.monotonic() - t0, 5.0)
        self.assertTrue(any("[timeout]" in ln for ln in logs_to), logs_to)
        with self.assertRaises(subprocess.TimeoutExpired):
            _run_maybe_streamed(sleep_cmd, check=True, timeout_sec=0.25)

        # stall_timeout_sec kills silent hangs but allows active periodic output past the stall window
        stall_logs: list[str] = []
        rc_stall = _run_maybe_streamed(sleep_cmd, check=False, log_cb=stall_logs.append, stall_timeout_sec=0.25, timeout_sec=10.0)
        self.assertEqual(rc_stall, 124)
        self.assertTrue(any("No output" in ln for ln in stall_logs), stall_logs)
        alive_cmd = [
            sys.executable,
            "-c",
            "import time\nfor i in range(5):\n print(f'tick {i}', flush=True)\n time.sleep(0.1)\n",
        ]
        rc_alive = _run_maybe_streamed(alive_cmd, check=False, log_cb=lambda _m: None, stall_timeout_sec=0.35, timeout_sec=10.0)
        self.assertEqual(rc_alive, 0)

        # Build a tiny local shallow-marked git repo and a linked worktree pointing at its commondir
        git_bin = self.cfg.tool_bin("git_bin", ("git",))
        self.assertIsNotNone(git_bin)
        env_git = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.invalid",
        }
        oma_dir = self.cfg.paths.oma_root
        _rmtree_safe(oma_dir)
        oma_dir.mkdir(parents=True, exist_ok=True)
        subprocess.run([git_bin, "-C", str(oma_dir), "init", "-q"], check=True, env=env_git)
        (oma_dir / "tools").mkdir(parents=True, exist_ok=True)
        (oma_dir / "tools" / "oma.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        subprocess.run([git_bin, "-C", str(oma_dir), "add", "tools/oma.sh"], check=True, env=env_git)
        subprocess.run([git_bin, "-C", str(oma_dir), "commit", "-q", "-m", "init"], check=True, env=env_git)
        head_sha = subprocess.check_output(
            [git_bin, "-C", str(oma_dir), "rev-parse", "HEAD"], text=True, encoding="utf-8"
        ).strip()
        (oma_dir / ".git" / "shallow").write_text(head_sha + "\n", encoding="utf-8")
        self.assertTrue(_repo_is_shallow(oma_dir))

        wt_dir = self.ws / "wt_shallow_sub" / "open-math-agents"
        wt_dir.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run([git_bin, "-C", str(oma_dir), "worktree", "add", "--detach", str(wt_dir), "HEAD"], check=True, env=env_git)
        self.assertTrue(_repo_is_shallow(wt_dir))

        # 2) _fetch_upstream_main_locked passes --depth=1 + --filter=blob:none + timeout_sec,
        #    and NEVER falls back to a non-shallow fetch on a shallow repo.
        seen_cmds: list[dict] = []

        def _fake_shallow_err(cmd, **kw):
            seen_cmds.append({"cmd": list(cmd), "timeout_sec": kw.get("timeout_sec"), "hb": kw.get("heartbeat_cb")})
            cb = kw.get("log_cb")
            if cb:
                cb("fatal: shallow file has changed / depth not supported")
            return 128

        warns: list[str] = []
        with mock.patch("lts_fleet.setup_init._run_maybe_streamed", side_effect=_fake_shallow_err):
            ok_f = _fetch_upstream_main_locked(
                git_bin, oma_dir, cfg=self.cfg, timeout_sec=42.0, log_cb=lambda _m: None, warnings=warns
            )
        self.assertFalse(ok_f)
        self.assertEqual(len(seen_cmds), 1, f"Must not retry non-shallow on shallow repo: {seen_cmds}")
        self.assertIn("--depth=1", seen_cmds[0]["cmd"])
        self.assertIn("--filter=blob:none", seen_cmds[0]["cmd"])
        self.assertEqual(seen_cmds[0]["timeout_sec"], 42.0)
        self.assertIsNotNone(seen_cmds[0]["hb"])

        # Timeout path returns False when upstream/main is absent and records timeout warning
        warns_to: list[str] = []
        with mock.patch("lts_fleet.setup_init._run_maybe_streamed", return_value=124):
            ok_to = _fetch_upstream_main_locked(
                git_bin, oma_dir, cfg=self.cfg, timeout_sec=33.0, log_cb=lambda _m: None, warnings=warns_to
            )
        self.assertFalse(ok_to)
        self.assertTrue(any("timed out after 33s" in w for w in warns_to), warns_to)

        # 3) _ensure_oma_remotes_and_upstream(skip_fetch_if_seeded=False) seeds from HEAD when missing & fetch fails
        warns_seed: list[str] = []
        with mock.patch("lts_fleet.setup_init._fetch_upstream_main_locked", return_value=False) as m_fetch_miss:
            _ensure_oma_remotes_and_upstream(
                git_bin, oma_dir, "lefttosolve2", None, cfg=self.cfg, skip_fetch_if_seeded=False, warnings=warns_seed, log_cb=lambda _m: None
            )
        m_fetch_miss.assert_called_once()
        self.assertEqual(m_fetch_miss.call_args.kwargs.get("timeout_sec"), 60.0)
        seeded_sha = subprocess.check_output(
            [git_bin, "-C", str(oma_dir), "rev-parse", "refs/remotes/upstream/main"], text=True, encoding="utf-8"
        ).strip()
        self.assertEqual(seeded_sha, head_sha)
        self.assertTrue(any("Seeded refs/remotes/upstream/main from local HEAD" in w for w in warns_seed), warns_seed)

        # Once refs/remotes/upstream/main exists, skip_fetch_if_seeded=False skips network fetch completely
        with mock.patch("lts_fleet.setup_init._fetch_upstream_main_locked", side_effect=AssertionError("must skip fetch")):
            _ensure_oma_remotes_and_upstream(
                git_bin, oma_dir, "lefttosolve2", None, cfg=self.cfg, skip_fetch_if_seeded=False, log_cb=lambda _m: None
            )

        # 4) discover._sync_upstream_and_metadata passes --depth=1 on shallow repo (and falls back to --depth=1 without --filter)
        disc_cmds: list[list[str]] = []

        def _fake_disc_run(cmd, **_kw):
            disc_cmds.append(list(cmd))
            if "--filter=blob:none" in cmd:
                return subprocess.CompletedProcess(cmd, 128, "", "fatal: uploadpack.allowFilter not supported")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch("lts_fleet.discover.subprocess.run", side_effect=_fake_disc_run):
            _sync_upstream_and_metadata(self.cfg)
        fetch_disc = [c for c in disc_cmds if "fetch" in c]
        self.assertEqual(len(fetch_disc), 2, fetch_disc)
        self.assertIn("--depth=1", fetch_disc[0])
        self.assertIn("--filter=blob:none", fetch_disc[0])
        self.assertIn("--depth=1", fetch_disc[1])
        self.assertNotIn("--filter=blob:none", fetch_disc[1])

        # 5) submitter._run_oma_send passes --depth=1 on a shallow-commondir linked worktree
        sub_wt_oma = self.cfg.paths.submitter_oma("submitter")
        sub_wt_fc = self.cfg.paths.submitter_fc("submitter")
        _rmtree_safe(sub_wt_oma)
        sub_wt_oma.parent.mkdir(parents=True, exist_ok=True)
        sub_wt_fc.mkdir(parents=True, exist_ok=True)
        subprocess.run([git_bin, "-C", str(oma_dir), "worktree", "add", "--detach", str(sub_wt_oma), "HEAD"], check=True, env=env_git)
        (sub_wt_oma / ".oma" / "batch").mkdir(parents=True, exist_ok=True)
        sub_cmds: list[list[str]] = []

        def _fake_sub_proc(cmd, **_kw):
            sub_cmds.append(list(cmd))
            return mock.Mock(returncode=0, stdout="ok", stderr="", timed_out=False)

        with mock.patch("lts_fleet.submitter.run_managed_subprocess", side_effect=_fake_sub_proc), \
             mock.patch("lts_fleet.submitter._try_sync_fork_upstream"), \
             mock.patch.object(self.cfg, "resolve_bash", return_value="bash"):
            rc_s, _out_s = _run_oma_send(self.cfg, sub_wt_oma, sub_wt_fc, 30)
        self.assertEqual(rc_s, 0)
        sub_fetches = [c for c in sub_cmds if "fetch" in c]
        self.assertEqual(len(sub_fetches), 1, sub_fetches)
        self.assertIn("--depth=1", sub_fetches[0])
        self.assertIn("--filter=blob:none", sub_fetches[0])

        # 6) collect_doctor_report emits oma_shallow as "ok" (not "warn")
        doc = collect_doctor_report(self.cfg)
        shallow_chk = next((c for c in doc["checks"] if c["id"] == "oma_shallow"), None)
        self.assertIsNotNone(shallow_chk, doc["checks"])
        self.assertEqual(shallow_chk["status"], "ok", shallow_chk)

    def test_windowsapps_codex_binary_discovery_and_dispatch_flags(self) -> None:
        from lts_fleet.harnesses.dispatch import _resolve_cli_binary, build_worker_launch_bundle, pool_runtime_status
        from lts_fleet.harnesses.registry import _resolve_first_binary

        fake_pf = Path(self._tmp.name) / "ProgramFiles"
        fake_codex = fake_pf / "WindowsApps" / "OpenAI.Codex_26.1218.6710.0_x64__test" / "app" / "resources" / "codex.exe"
        fake_codex.parent.mkdir(parents=True)
        fake_codex.write_bytes(b"MZ")
        fake_home = Path(self._tmp.name) / "empty_home"
        fake_home.mkdir()

        self.cfg.data["pools"] = [
            {
                "name": "cx",
                "harness": "codex",
                "model": "default",
                "workers": 1,
                "worker_names": ["a"],
                "tier": "any",
            }
        ]
        self.cfg.save()

        with (
            mock.patch("lts_fleet.harnesses.registry.sys.platform", "win32"),
            mock.patch("lts_fleet.harnesses.registry.Path.home", return_value=fake_home),
            mock.patch("lts_fleet.harnesses.registry.shutil.which", return_value=None),
            mock.patch("lts_fleet.harnesses.dispatch.shutil.which", return_value=None),
            mock.patch("lts_fleet.harnesses.dispatch._codex_supported_exec_flags", return_value=frozenset()),
            mock.patch.dict(
                os.environ,
                {
                    "ProgramFiles": str(fake_pf),
                    "LOCALAPPDATA": str(fake_home / "empty_local"),
                    "APPDATA": str(fake_home / "empty_roam"),
                },
            ),
        ):
            self.assertEqual(_resolve_first_binary(("codex",)), str(fake_codex))
            self.assertEqual(_resolve_cli_binary("codex"), str(fake_codex))

            bundle = build_worker_launch_bundle(self.cfg, "a")
            self.assertEqual(bundle["mode"], "cli_dispatch")
            self.assertTrue(bundle["binary_available"])
            cmd = bundle["command"]
            self.assertEqual(cmd[0], str(fake_codex))
            self.assertEqual(cmd[1:5], ["exec", "--skip-git-repo-check", "-s", "workspace-write"])
            self.assertIn("-C", cmd)
            self.assertEqual(cmd[cmd.index("-C") + 1], str(self.cfg.paths.root))
            self.assertIn("--add-dir", cmd)
            self.assertEqual(cmd[cmd.index("--add-dir") + 1], str(self.cfg.paths.worker_base("a")))
            self.assertIn(str(self.cfg.paths.root / "prompts" / "ready" / "solver-a.md"), cmd[-1])

            ps = pool_runtime_status(self.cfg)
            self.assertEqual(len(ps["pools"]), 1)
            self.assertTrue(ps["pools"][0]["binary_available"])

    def test_codex_trust_flag_gating(self) -> None:
        from lts_fleet.harnesses.dispatch import _build_cli_command

        codex_cfg = self.cfg.paths.root / ".codex" / "config.toml"
        codex_cfg.parent.mkdir(parents=True, exist_ok=True)
        codex_cfg.write_text('[mcp_servers."lefttosolve-fleet"]\ncommand = "lts-fleet"\n', encoding="utf-8")

        with mock.patch("lts_fleet.harnesses.dispatch._resolve_win_cmd_wrapper", side_effect=lambda b: [b]), \
             mock.patch("lts_fleet.harnesses.dispatch._codex_supports_trust_flag", return_value=True):
            cmd_on = _build_cli_command(
                self.cfg,
                harness="codex",
                model="default",
                workdir=self.cfg.paths.worker_base("a"),
                bootstrap_instruction="run solver",
                resolved_bin="codex",
            )
        self.assertIn("-c", cmd_on)
        self.assertTrue(any("mcp_servers.lefttosolve-fleet.args=" in a for a in cmd_on), cmd_on)
        self.assertNotIn("--trust", cmd_on)

        with mock.patch("lts_fleet.harnesses.dispatch._resolve_win_cmd_wrapper", side_effect=lambda b: [b]), \
             mock.patch("lts_fleet.harnesses.dispatch._codex_supports_trust_flag", return_value=False):
            cmd_off = _build_cli_command(
                self.cfg,
                harness="codex",
                model="default",
                workdir=self.cfg.paths.worker_base("a"),
                bootstrap_instruction="run solver",
                resolved_bin="codex",
            )
        self.assertNotIn("--trust", cmd_off)

        codex_cfg.unlink()
        with mock.patch("lts_fleet.harnesses.dispatch._resolve_win_cmd_wrapper", side_effect=lambda b: [b]), \
             mock.patch("lts_fleet.harnesses.dispatch._codex_supports_trust_flag", return_value=True):
            cmd_nocfg = _build_cli_command(
                self.cfg,
                harness="codex",
                model="default",
                workdir=self.cfg.paths.worker_base("a"),
                bootstrap_instruction="run solver",
                resolved_bin="codex",
            )
        self.assertNotIn("--trust", cmd_nocfg)

    def test_doctor_auto_heals_workspace_issues_and_remote_lake_ok(self) -> None:
        from lts_fleet.setup_init import collect_doctor_report

        git_bin = self.cfg.tool_bin("git_bin", ("git",))
        self.assertIsNotNone(git_bin)
        env_git = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.invalid",
        }
        self.cfg.data["github_handle"] = "healuser"
        self.cfg.data["backend"] = {"provider": "ssh", "fallback_local": False, "nodes": [], "options": {}}
        self.cfg.data.setdefault("submission", {})["oma_sandbox"] = "off"
        self.cfg.save()
        self.cfg.save()
        bak_bytes = self.cfg.config_path.read_bytes()
        # 1) Corrupt fleet.config.json with valid .json.bak
        self.cfg.config_path.write_text("{corrupt", encoding="utf-8")

        # 2) Build shared formal-conjectures with 2 commits + mathlib cache dir
        fc_root = self.cfg.paths.fc_root
        fc_root.mkdir(parents=True, exist_ok=True)
        subprocess.run([git_bin, "-C", str(fc_root), "init", "-q"], check=True, env=env_git)
        (fc_root / "README.md").write_text("v1\n", encoding="utf-8", newline="\n")
        subprocess.run([git_bin, "-c", "core.autocrlf=false", "-C", str(fc_root), "add", "README.md"], check=True, env=env_git)
        subprocess.run([git_bin, "-c", "core.autocrlf=false", "-C", str(fc_root), "commit", "-q", "-m", "v1"], check=True, env=env_git)
        old_sha = subprocess.check_output([git_bin, "-C", str(fc_root), "rev-parse", "HEAD"], text=True).strip()
        (fc_root / "README.md").write_text("v2\n", encoding="utf-8", newline="\n")
        subprocess.run([git_bin, "-c", "core.autocrlf=false", "-C", str(fc_root), "add", "README.md"], check=True, env=env_git)
        subprocess.run([git_bin, "-c", "core.autocrlf=false", "-C", str(fc_root), "commit", "-q", "-m", "v2"], check=True, env=env_git)
        want_sha = subprocess.check_output([git_bin, "-C", str(fc_root), "rev-parse", "HEAD"], text=True).strip()
        (fc_root / ".lake" / "packages" / "mathlib").mkdir(parents=True, exist_ok=True)

        # 3) Build open-math-agents pointing origin to read-only upstream, missing refs/remotes/upstream/main, pinned to want_sha
        oma_root = self.cfg.paths.oma_root
        oma_root.mkdir(parents=True, exist_ok=True)
        subprocess.run([git_bin, "-C", str(oma_root), "init", "-q"], check=True, env=env_git)
        (oma_root / "tools").mkdir(parents=True, exist_ok=True)
        (oma_root / "tools" / "oma.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8", newline="\n")
        (oma_root / "data").mkdir(parents=True, exist_ok=True)
        (oma_root / "data" / "catalog.json").write_text(json.dumps({"meta": {"upstreamCommit": want_sha}}), encoding="utf-8", newline="\n")
        subprocess.run([git_bin, "-c", "core.autocrlf=false", "-C", str(oma_root), "add", "-A"], check=True, env=env_git)
        subprocess.run([git_bin, "-c", "core.autocrlf=false", "-C", str(oma_root), "commit", "-q", "-m", "init"], check=True, env=env_git)
        subprocess.run(
            [git_bin, "-C", str(oma_root), "remote", "add", "origin", "https://github.com/lefttosolve2/open-math-agents.git"],
            check=True,
        )

        # 4) Stale git ref lockfile (>60s old) + leftover temp clone dir
        stale_lock = oma_root / ".git" / "refs" / "remotes" / "upstream" / "main.lock"
        stale_lock.parent.mkdir(parents=True, exist_ok=True)
        stale_lock.write_text("", encoding="utf-8")
        old_ts = time.time() - 2400.0
        os.utime(stale_lock, (old_ts, old_ts))
        tmp_clone = self.ws / ".open-math-agents.clone.9999999.tmp"
        tmp_clone.mkdir(parents=True, exist_ok=True)
        os.utime(tmp_clone, (old_ts, old_ts))

        # 5) Drifted worker-a formal-conjectures checkout + missing submitter .lake/packages link
        wa_fc = self.cfg.paths.worker_fc("a")
        subprocess.run([git_bin, "-c", "core.autocrlf=false", "clone", "-q", str(fc_root), str(wa_fc)], check=True)
        subprocess.run([git_bin, "-c", "core.autocrlf=false", "-C", str(wa_fc), "checkout", "-q", old_sha], check=True)
        sub_fc = self.cfg.paths.submitter_fc("submitter")
        subprocess.run([git_bin, "-c", "core.autocrlf=false", "clone", "-q", str(fc_root), str(sub_fc)], check=True)
        sub_oma = self.cfg.paths.submitter_oma("submitter")
        (sub_oma / "tools").mkdir(parents=True, exist_ok=True)
        (sub_oma / "tools" / "oma.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        (sub_oma / ".git").mkdir(parents=True, exist_ok=True)

        corrupt_cfg = FleetConfig.load(explicit_path=self.cfg.config_path, allow_corrupt=True)
        with (
            mock.patch.object(FleetConfig, "resolve_lake", return_value=None),
            mock.patch("lts_fleet.setup_init._bwrap_is_usable", return_value=(False, "disabled")),
        ):
            rep_ro = collect_doctor_report(corrupt_cfg)
            self.assertEqual(rep_ro["healed"], [])
            rep = collect_doctor_report(corrupt_cfg, auto_heal=True)

        by_id = {c["id"]: c for c in rep["checks"]}
        self.assertTrue(rep["healed"], rep)
        self.assertFalse(tmp_clone.exists())
        self.assertFalse(stale_lock.exists())
        self.assertEqual(self.cfg.config_path.read_bytes(), bak_bytes)
        self.assertNotIn("config_parse", by_id)
        self.assertNotIn("git_ref_locks", by_id)
        self.assertEqual(rep["interrupted_artifacts"], [])
        self.assertEqual(by_id["oma_upstream"]["status"], "ok", by_id["oma_upstream"])
        self.assertEqual(by_id["oma_origin"]["status"], "warn", by_id["oma_origin"])
        self.assertNotIn("worker_a_fc_pin", by_id)
        wa_head = subprocess.check_output([git_bin, "-C", str(wa_fc), "rev-parse", "HEAD"], text=True).strip()
        self.assertEqual(wa_head, want_sha)
        self.assertNotIn("submitter_submitter_mathlib", by_id)
        self.assertTrue((sub_fc / ".lake" / "packages" / "mathlib").is_dir())
        self.assertEqual(by_id["lake"]["status"], "ok", by_id["lake"])

        # With allow_network=True and gh confirming the writable fork exists, auto-heal updates origin.
        from lts_fleet.setup_init import _doctor_probe_run as _real_doctor_probe_run

        fake_gh = str(self.ws / "fake_gh")
        real_tool_bin = FleetConfig.tool_bin

        def _fake_tool_bin(self_cfg, key, *args, **kwargs):
            if key == "gh_bin":
                return fake_gh
            return real_tool_bin(self_cfg, key, *args, **kwargs)

        def _fake_probe_run(cmd, *args, **kwargs):
            if cmd and list(cmd[:4]) == [fake_gh, "repo", "view", "healuser/open-math-agents"]:
                return subprocess.CompletedProcess(list(cmd), 0, "healuser/open-math-agents\n", ""), ""
            if cmd and cmd[0] == fake_gh and list(cmd[1:3]) == ["auth", "status"]:
                return subprocess.CompletedProcess(list(cmd), 0, "", ""), ""
            return _real_doctor_probe_run(cmd, *args, **kwargs)

        with mock.patch.object(FleetConfig, "resolve_lake", return_value=None), \
             mock.patch.object(FleetConfig, "tool_bin", _fake_tool_bin), \
             mock.patch("lts_fleet.setup_init._doctor_probe_run", side_effect=_fake_probe_run):
            rep_net = collect_doctor_report(corrupt_cfg, auto_heal=True, allow_network=True)

        by_id_net = {c["id"]: c for c in rep_net["checks"]}
        self.assertEqual(by_id_net["oma_origin"]["status"], "ok", by_id_net["oma_origin"])
        self.assertIn("healuser/open-math-agents.git", by_id_net["oma_origin"]["message"])

    def test_claude_dispatch_flags_and_portable_bin_on_child_path(self) -> None:
        from lts_fleet.harnesses.dispatch import (
            _build_cli_command,
            _spawn_pool_worker,
            _validate_cmd_shim_argv,
            build_overseer_launch_bundle,
            build_worker_launch_bundle,
        )
        from lts_fleet.harnesses.registry import (
            CLAUDE_WORKSPACE_ALLOWED_TOOLS,
            ensure_claude_workspace_permissions,
            register_harness_mcp,
        )

        # register_harness_mcp must NOT auto-create .claude/settings.json (avoids untrusted-workspace noise)
        claude_settings = self.cfg.paths.root / ".claude" / "settings.json"
        if claude_settings.exists():
            claude_settings.unlink()
        reg_res = register_harness_mcp(self.cfg, "claude-code", scope="workspace")
        self.assertTrue(reg_res["ok"])
        self.assertFalse(claude_settings.exists())

        # Direct helper still preserves unrelated keys and is idempotent
        claude_settings.parent.mkdir(parents=True, exist_ok=True)
        claude_settings.write_text(json.dumps({"customKey": "keep-me"}), encoding="utf-8")
        res1 = ensure_claude_workspace_permissions(self.cfg)
        self.assertTrue(res1["ok"] and res1["changed"])
        parsed_cs = json.loads(claude_settings.read_text(encoding="utf-8"))
        self.assertEqual(parsed_cs["customKey"], "keep-me")
        for tool in CLAUDE_WORKSPACE_ALLOWED_TOOLS:
            self.assertIn(tool, parsed_cs["permissions"]["allow"])
        res2 = ensure_claude_workspace_permissions(self.cfg)
        self.assertTrue(res2["ok"] and not res2["changed"])

        wb = build_worker_launch_bundle(self.cfg, "a")
        self.assertIn("HEADLESS", wb["bootstrap_instruction"])
        self.assertIn("UNATTENDED", wb["bootstrap_instruction"])
        _validate_cmd_shim_argv(wb["command"])
        ob = build_overseer_launch_bundle(self.cfg, "codex")
        self.assertIn("HEADLESS", ob["bootstrap_instruction"])
        self.assertIn("UNATTENDED", ob["bootstrap_instruction"])
        _validate_cmd_shim_argv(ob["command"])

        fleet_mcp_solver = self.cfg.paths.claims_dir / ".mcp_fleet_solver.json"
        fleet_mcp_solver.parent.mkdir(parents=True, exist_ok=True)
        fleet_mcp_solver.write_text(
            json.dumps({"mcpServers": {"lefttosolve-fleet": {"command": sys.executable, "args": []}}}),
            encoding="utf-8",
        )
        cmd = _build_cli_command(
            self.cfg,
            harness="claude-code",
            model="default",
            workdir=self.cfg.paths.worker_base("a"),
            bootstrap_instruction="run solver",
            resolved_bin="claude",
        )
        self.assertEqual(cmd[:3], ["claude", "-p", "run solver"])
        self.assertIn("--add-dir", cmd)
        self.assertEqual(cmd[cmd.index("--add-dir") + 1], str(self.cfg.paths.root))
        self.assertIn("--permission-mode", cmd)
        self.assertEqual(cmd[cmd.index("--permission-mode") + 1], "acceptEdits")
        self.assertIn("--allowedTools", cmd)
        allowed_tools = cmd[cmd.index("--allowedTools") + 1]
        for tool in ("mcp__lefttosolve-fleet__*", "Bash", "PowerShell", "Read", "Edit", "Write", "Glob", "Grep"):
            self.assertIn(tool, allowed_tools)
        self.assertIn("--disallowedTools", cmd)
        disallowed = cmd[cmd.index("--disallowedTools") + 1]
        self.assertIn("fleet.config.json", disallowed)
        self.assertIn("PAUSED.flag", disallowed)
        self.assertIn("--mcp-config", cmd)
        self.assertEqual(Path(cmd[cmd.index("--mcp-config") + 1]).resolve(), fleet_mcp_solver.resolve())

        fake_root = Path(self._tmp.name) / "portable_app"
        fake_rt = fake_root / "runtime"
        fake_bin = fake_root / "bin"
        fake_rt.mkdir(parents=True)
        fake_bin.mkdir(parents=True)
        fake_py = fake_rt / "python.exe"
        fake_py.write_bytes(b"MZ")
        (fake_bin / "lts-fleet.cmd").write_text("@echo off\n", encoding="utf-8")

        captured_env: dict[str, str] = {}

        def _fake_popen(_cmd, **kwargs):
            captured_env.update(kwargs.get("env") or {})
            return mock.MagicMock(pid=12345)

        log_p = self.cfg.paths.daemon_logs_dir / "pool_test_a.log"
        with (
            mock.patch("lts_fleet.harnesses.dispatch.sys.executable", str(fake_py)),
            mock.patch("lts_fleet.harnesses.dispatch.subprocess.Popen", side_effect=_fake_popen),
        ):
            _spawn_pool_worker(
                ["echo", "hi"],
                cwd=self.cfg.paths.worker_base("a"),
                log_path=log_p,
                bundle_env={"LTS_WORKER_ID": "a"},
            )
        norm_parts = set()
        for p in captured_env.get("PATH", "").split(os.pathsep):
            if not p:
                continue
            norm_parts.add(os.path.normcase(os.path.normpath(p)))
            try:
                norm_parts.add(os.path.normcase(os.path.normpath(str(Path(p).resolve()))))
            except OSError:
                pass
        self.assertIn(os.path.normcase(os.path.normpath(str(fake_bin.resolve()))), norm_parts)

    def test_claude_workspace_mcp_auto_provisioned_across_entry_points(self) -> None:
        from lts_fleet.config import FleetConfig
        from lts_fleet.harnesses.dispatch import start_pool_workers
        from lts_fleet.service import FleetService
        from lts_fleet.setup_init import provision_workspace

        # 1) start_pool_workers: dry_run must NOT create .mcp.json; real start creates it and passes --mcp-config
        ws_pool = Path(self._tmp.name) / "ws_claude_pool"
        ws_pool.mkdir(parents=True, exist_ok=True)
        cfg_pool = FleetConfig(
            {
                "schema_version": 2,
                "workspace": str(ws_pool),
                "github_handle": "tester",
                "pools": [{"name": "claude-code", "harness": "claude-code", "workers": 1, "model": "default", "tier": "any"}],
            },
            ws_pool / "fleet.config.json",
        )
        cfg_pool.save()
        cfg_pool.paths.ensure_runtime_dirs()
        mcp_pool = cfg_pool.paths.claims_dir / ".mcp_fleet_solver.json"
        cs_pool = ws_pool / ".claude" / "settings.json"
        dry_res = start_pool_workers(cfg_pool, "claude-code", dry_run=True)
        self.assertTrue(dry_res["ok"])
        self.assertFalse(mcp_pool.exists())
        self.assertFalse(cs_pool.exists())

        spawned_cmds: list[list[str]] = []

        def _fake_spawn(cmd, **_kwargs):
            spawned_cmds.append(list(cmd))
            proc = mock.MagicMock(pid=54321)
            proc.poll.return_value = None
            return proc

        with (
            mock.patch("lts_fleet.harnesses.dispatch._resolve_cli_binary", return_value="claude"),
            mock.patch("lts_fleet.harnesses.dispatch._spawn_pool_worker", side_effect=_fake_spawn),
            mock.patch("lts_fleet.harnesses.dispatch.process_start_id", return_value="100"),
            mock.patch("lts_fleet.harnesses.dispatch.time.sleep", return_value=None),
        ):
            up_res = start_pool_workers(cfg_pool, "claude-code", dry_run=False)
        self.assertTrue(up_res["ok"], up_res)
        self.assertTrue(mcp_pool.is_file())
        self.assertFalse(cs_pool.exists())
        self.assertEqual(len(spawned_cmds), 1)
        self.assertIn("--mcp-config", spawned_cmds[0])
        self.assertEqual(
            Path(spawned_cmds[0][spawned_cmds[0].index("--mcp-config") + 1]).resolve(),
            mcp_pool.resolve(),
        )

        # 2) provision_workspace(skip_clone=True) with claude-code pool auto-creates .mcp.json
        ws_init = Path(self._tmp.name) / "ws_claude_init"
        ws_init.mkdir(parents=True, exist_ok=True)
        cfg_init = FleetConfig(
            {
                "schema_version": 2,
                "workspace": str(ws_init),
                "github_handle": "tester",
                "pools": [{"name": "claude-code", "harness": "claude-code", "workers": 1, "model": "default", "tier": "any"}],
            },
            ws_init / "fleet.config.json",
        )
        init_res = provision_workspace(cfg_init, skip_clone=True, log_cb=lambda _m: None)
        self.assertTrue(init_res["ok"], init_res)
        self.assertTrue((ws_init / ".mcp.json").is_file())
        self.assertFalse((ws_init / ".claude" / "settings.json").exists())

        # 3) FleetService.save_settings adding a claude-code pool auto-creates .mcp.json
        ws_svc = Path(self._tmp.name) / "ws_claude_svc"
        ws_svc.mkdir(parents=True, exist_ok=True)
        cfg_svc = FleetConfig(
            {
                "schema_version": 2,
                "workspace": str(ws_svc),
                "github_handle": "tester",
                "pools": [{"name": "default", "harness": "codex", "workers": 1, "model": "default", "tier": "any"}],
            },
            ws_svc / "fleet.config.json",
        )
        cfg_svc.save()
        cfg_svc.paths.ensure_runtime_dirs()
        self.assertFalse((ws_svc / ".mcp.json").exists())
        svc = FleetService(config_path=cfg_svc.config_path, start_dir=ws_svc, run_recovery=False)
        save_res = svc.save_settings(
            {
                "pools": [
                    {"name": "default", "harness": "codex", "workers": 1, "model": "default", "tier": "any"},
                    {"name": "claude-code", "harness": "claude-code", "workers": 1, "model": "default", "tier": "any"},
                ]
            },
            auto_regen_prompts=False,
        )
        self.assertTrue(save_res["ok"], save_res)
        self.assertTrue((ws_svc / ".mcp.json").is_file())
        self.assertFalse((ws_svc / ".claude" / "settings.json").exists())

    def test_discard_stale_midcycle_wake_preserves_auth_wakes(self) -> None:
        from lts_fleet.harnesses.dispatch import _discard_stale_midcycle_wake

        wake_p = Path(self._tmp.name) / "overseer_claude-code.wake"
        wake_p.write_text(json.dumps({"reason": "workers_revived"}), encoding="utf-8")
        self.assertTrue(_discard_stale_midcycle_wake(wake_p))
        self.assertFalse(wake_p.exists())

        wake_p.write_text(json.dumps({"reason": "auth_switched"}), encoding="utf-8")
        self.assertFalse(_discard_stale_midcycle_wake(wake_p))
        self.assertTrue(wake_p.exists())

    def test_auto_heal_reaps_dead_daemon_records_preserves_live_and_pool_records(self) -> None:
        from lts_fleet.resources import host_boot_id, process_start_id
        from lts_fleet.setup_init import auto_heal_workspace

        daemons_dir = self.cfg.paths.daemons_dir
        daemons_dir.mkdir(parents=True, exist_ok=True)
        dead_rec = daemons_dir / "refresher.json"
        live_rec = daemons_dir / "hygiene.json"
        pool_rec = daemons_dir / "pool_default_a.json"
        live_pool_rec = daemons_dir / "pool_default_b.json"

        dead_rec.write_text(
            json.dumps({"name": "refresher", "pid": 99999999, "boot_id": "stale-boot"}),
            encoding="utf-8",
        )
        live_rec.write_text(
            json.dumps(
                {
                    "name": "hygiene",
                    "pid": os.getpid(),
                    "boot_id": host_boot_id(),
                    "proc_start": process_start_id(os.getpid()),
                }
            ),
            encoding="utf-8",
        )
        pool_rec.write_text(
            json.dumps({"name": "pool_default_a", "pid": 99999998, "boot_id": "stale-boot"}),
            encoding="utf-8",
        )
        live_pool_rec.write_text(
            json.dumps(
                {
                    "name": "pool_default_b",
                    "pid": os.getpid(),
                    "boot_id": host_boot_id(),
                    "proc_start": process_start_id(os.getpid()),
                }
            ),
            encoding="utf-8",
        )

        healed = auto_heal_workspace(self.cfg)
        self.assertFalse(dead_rec.exists())
        self.assertTrue(live_rec.exists())
        self.assertFalse(pool_rec.exists())
        self.assertTrue(live_pool_rec.exists())
        self.assertTrue(any("Cleared stale daemon record: refresher.json" in h for h in healed), healed)
        self.assertTrue(any("Cleared stale daemon record: pool_default_a.json" in h for h in healed), healed)

    def test_harvested_atomic_check_verdict_no_transfer_and_fifo_heartbeat(self) -> None:
        from lts_fleet.backend import _validate_oma_check_verdict
        from lts_fleet.submitter import _TRANSIENT_VERIFY_ERROR_RE

        # 1. 8-hour cache TTL + expanded transient error patterns
        self.assertEqual(VERIFY_CACHE_TTL_SEC, 28800)
        for sample in (
            "could not write the batch",
            "GitHub is busy (HTTP 429)",
            "expected flush after ref listing",
            "paging file is too small",
            "fatal: Unable to create 'index.lock'",
            "cannot lock ref 'refs/heads/main'",
            "FAULT: transient read error",
        ):
            self.assertIsNotNone(_TRANSIENT_VERIFY_ERROR_RE.search(sample), f"Missing transient match for: {sample}")

        # 2. _validate_oma_check_verdict strict contract
        oma_dir = self.cfg.paths.submitter_oma("submitter")
        oma_sh = oma_dir / "tools" / "oma.sh"
        oma_sh.parent.mkdir(parents=True, exist_ok=True)
        proof_p = oma_dir / "proofs" / "vtest.lean"
        proof_p.parent.mkdir(parents=True, exist_ok=True)
        proof_p.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        verdict_p = oma_dir / ".oma" / "verdict.json"
        verdict_p.parent.mkdir(parents=True, exist_ok=True)

        # Mock oma.sh without verdict.json support passes cleanly
        oma_sh.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        verdict_p.unlink(missing_ok=True)
        self.assertEqual(_validate_oma_check_verdict(oma_dir, oma_sh, proof_p), (True, ""))

        # Real-like oma.sh referencing verdict.json fails closed when missing, mismatched, or rejected
        oma_sh.write_text("#!/usr/bin/env bash\n# writes .oma/verdict.json\nexit 0\n", encoding="utf-8")
        ok_m, err_m = _validate_oma_check_verdict(oma_dir, oma_sh, proof_p)
        self.assertFalse(ok_m)
        self.assertIn("VERDICT_MISSING", err_m)

        verdict_p.write_text(json.dumps({"file": "proofs/other.lean", "verdict": "accepted"}), encoding="utf-8")
        self.assertFalse(_validate_oma_check_verdict(oma_dir, oma_sh, proof_p)[0])

        verdict_p.write_text(json.dumps({"file": "proofs/vtest.lean", "verdict": "rejected"}), encoding="utf-8")
        self.assertFalse(_validate_oma_check_verdict(oma_dir, oma_sh, proof_p)[0])

        verdict_p.write_text(json.dumps({"file": "proofs/vtest.lean", "verdict": "accepted"}), encoding="utf-8")
        self.assertEqual(_validate_oma_check_verdict(oma_dir, oma_sh, proof_p), (True, ""))

        # 3. _process_atomic_multi_bundle calls check_only=True (zero per-item oma.sh submit) and stages 5-col queue.tsv
        w_oma = self.cfg.paths.worker_oma("a")
        (w_oma / "reductions" / "chkonly.R1.lean").write_text("def H1 : Prop := True\n", encoding="utf-8")
        (w_oma / "proofs" / "chkonly.R1.H1.lean").write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        stub = _StubBackend(self.cfg)
        q_path = oma_dir / ".oma" / "batch" / "queue.tsv"
        q_path.unlink(missing_ok=True)
        with mock.patch("lts_fleet.submitter.load_backend", return_value=stub), \
             mock.patch("lts_fleet.submitter._check_upstream_conflicts", return_value=[]), \
             mock.patch("lts_fleet.submitter._run_oma_send", return_value=(0, "sent ok")), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(run_atomic_submit(self.cfg, "a", ["chkonly.R1", "chkonly.R1.H1"], verify_only=False), 0)
            self.assertEqual(run_submitter_daemon(self.cfg, sub_name="submitter", once=True), 0)
        self.assertEqual(len(stub.verify_reqs), 2)
        self.assertTrue(all(r.check_only is True for r in stub.verify_reqs))
        rows = [ln for ln in q_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(rows), 2)
        for row in rows:
            cols = row.split("\t")
            self.assertEqual(len(cols), 5)
            self.assertTrue((oma_dir / ".oma" / "batch" / "files" / cols[2]).is_file())

        # 4. submit_fail_no_transfer guard catches remote rc=0 without batch transfer
        p_nt = w_oma / "proofs" / "notransfer.lean"
        p_nt.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        p_aq = w_oma / "proofs" / "alreadyq_msg.lean"
        p_aq.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(handoff_proof(self.cfg, "a", "notransfer"), 0)
            self.assertEqual(handoff_proof(self.cfg, "a", "alreadyq_msg"), 0)

        def _remote_no_transfer(req: VerifyRequest) -> VerifyResult:
            if req.problem_id == "alreadyq_msg":
                return VerifyResult(0, 0.01, 0.0, "proof already queued", "stub-remote")
            return VerifyResult(0, 0.01, 0.0, "ok (no row written)", "stub-remote")

        stub.verify_handler = _remote_no_transfer
        with mock.patch("lts_fleet.submitter.load_backend", return_value=stub), \
             mock.patch("lts_fleet.submitter.check_live_race_status", return_value=({}, True, "")), \
             mock.patch("lts_fleet.submitter._run_oma_send", return_value=(0, "sent ok")), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(run_submitter_daemon(self.cfg, sub_name="submitter", once=True), 0)
            self.assertEqual(run_submitter_daemon(self.cfg, sub_name="submitter", once=True), 0)
        self.assertTrue(any("notransfer" in p.name for p in self.cfg.paths.handoff_failed.glob("*.json")))
        self.assertFalse(any("notransfer" in p.name for p in self.cfg.paths.handoff_done.glob("*.json")))
        # Remote "already queued" without transferred queue_rows must NOT be falsely promoted to handoff_done
        self.assertFalse(any("alreadyq_msg" in p.name for p in self.cfg.paths.handoff_done.glob("*.json")))
        res_rows = [
            json.loads(ln)
            for ln in self.cfg.paths.handoff_results.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        self.assertTrue(any(r.get("event") == "submit_fail_no_transfer" and r.get("problem") == "notransfer" for r in res_rows))

        # 5. _acquire_atomic_fifo_ticket invokes heartbeat_fn while blocked
        holder = _acquire_atomic_fifo_ticket(self.cfg, "holder", timeout_sec=5.0, poll_sec=0.01)
        hb_calls: list[int] = []
        done_ev = threading.Event()

        def _waiter() -> None:
            tk = _acquire_atomic_fifo_ticket(
                self.cfg,
                "waiter",
                timeout_sec=5.0,
                poll_sec=0.01,
                heartbeat_fn=lambda: hb_calls.append(1),
                heartbeat_interval_sec=0.02,
            )
            _release_atomic_fifo_ticket(tk)
            done_ev.set()

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            th = threading.Thread(target=_waiter, daemon=True)
            th.start()
            hb_deadline = time.monotonic() + 1.5
            while not hb_calls and time.monotonic() < hb_deadline:
                time.sleep(0.02)
            _release_atomic_fifo_ticket(holder)
            self.assertTrue(done_ev.wait(timeout=3.0))
            th.join(timeout=2.0)
        self.assertGreaterEqual(len(hb_calls), 1)
        self.assertIn("[atomic-queue] waiting in FIFO", buf.getvalue())

    def test_atomic_fifo_ticket_parallel_distinct_roots_and_same_root_serialization(self) -> None:
        from types import SimpleNamespace
        from lts_fleet import submitter as sub_mod

        # 1. Distinct roots run concurrently when max_concurrency=2
        t_a1 = _acquire_atomic_fifo_ticket(
            self.cfg, "lane-a1", timeout_sec=2.0, poll_sec=0.01, max_concurrency=2, conflict_key="rootA"
        )
        t_b = _acquire_atomic_fifo_ticket(
            self.cfg, "lane-b", timeout_sec=2.0, poll_sec=0.01, max_concurrency=2, conflict_key="rootB"
        )

        # 2. Same root blocks even when max_concurrency=4
        same_acq = threading.Event()
        same_box: list[Path] = []

        def _wait_same() -> None:
            tk = _acquire_atomic_fifo_ticket(
                self.cfg, "lane-a2", timeout_sec=10.0, poll_sec=0.01, max_concurrency=4, conflict_key="rootA"
            )
            same_box.append(tk)
            same_acq.set()

        th_same = threading.Thread(target=_wait_same, daemon=True)
        th_same.start()
        time.sleep(0.08)
        self.assertFalse(same_acq.is_set(), "Same conflict_key must serialize strictly")

        # 3. Third distinct root blocks when max_concurrency=2 slots are full, acquires once rootB releases
        c_acq = threading.Event()
        c_box: list[Path] = []

        def _wait_c() -> None:
            tk = _acquire_atomic_fifo_ticket(
                self.cfg, "lane-c", timeout_sec=10.0, poll_sec=0.01, max_concurrency=2, conflict_key="rootC"
            )
            c_box.append(tk)
            c_acq.set()

        th_c = threading.Thread(target=_wait_c, daemon=True)
        th_c.start()
        time.sleep(0.08)
        self.assertFalse(c_acq.is_set(), "Third root must block while 2/2 slots are held")

        _release_atomic_fifo_ticket(t_b)
        # rootC is still behind rootA2 (older timestamp) and rootA1 -> wait until rootA1 releases?
        # Check: t_a1 (held, rootA) + t_a2 (waiting, rootA) = 2 older live tickets, so release t_a1 next
        _release_atomic_fifo_ticket(t_a1)
        self.assertTrue(same_acq.wait(timeout=10.0))
        self.assertTrue(c_acq.wait(timeout=10.0))
        th_same.join(timeout=10.0)
        th_c.join(timeout=10.0)
        _release_atomic_fifo_ticket(same_box[0])
        _release_atomic_fifo_ticket(c_box[0])

        # 4. Unscoped/legacy holder (conflict_key="") conservatively blocks a scoped waiter
        legacy = _acquire_atomic_fifo_ticket(
            self.cfg, "legacy", timeout_sec=10.0, poll_sec=0.01, max_concurrency=4, conflict_key=""
        )
        scoped_acq = threading.Event()
        scoped_box: list[Path] = []

        def _wait_scoped() -> None:
            tk = _acquire_atomic_fifo_ticket(
                self.cfg, "scoped", timeout_sec=10.0, poll_sec=0.01, max_concurrency=4, conflict_key="rootA"
            )
            scoped_box.append(tk)
            scoped_acq.set()

        th_sc = threading.Thread(target=_wait_scoped, daemon=True)
        th_sc.start()
        time.sleep(0.08)
        self.assertFalse(scoped_acq.is_set(), "Unscoped legacy ticket must block scoped waiter")
        _release_atomic_fifo_ticket(legacy)
        self.assertTrue(scoped_acq.wait(timeout=10.0))
        th_sc.join(timeout=10.0)
        _release_atomic_fifo_ticket(scoped_box[0])
        self.assertEqual(list(self.cfg.paths.atomic_tickets_dir.glob("*.ticket")), [])

        # 5. _check_upstream_conflicts backs off for 60s on HTTP 429 and falls back to git ls-tree
        self.assertEqual(sub_mod._UPSTREAM_FETCH_COALESCE_SEC, 45.0)
        fake_oma = self.cfg.paths.root / "fake_oma_429"
        (fake_oma / ".git").mkdir(parents=True, exist_ok=True)
        calls: list[list[str]] = []

        def _fake_run(cmd: list[str], **_kwargs: Any) -> Any:
            calls.append(list(cmd))
            if "fetch" in cmd:
                return SimpleNamespace(returncode=128, stdout="", stderr="error: RPC failed; HTTP 429 curl 22")
            if "ls-tree" in cmd:
                return SimpleNamespace(returncode=0, stdout="proofs/p429.lean\n", stderr="")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with sub_mod._UPSTREAM_FETCH_LOCK:
            sub_mod._UPSTREAM_FETCH_LAST_MONO.clear()
            sub_mod._UPSTREAM_FETCH_BACKOFF_UNTIL.clear()
        with mock.patch("lts_fleet.submitter._resolve_git_remote_url", return_value="https://example.invalid/repo.git"), \
             mock.patch("lts_fleet.submitter._git_ref_exists", return_value=True), \
             mock.patch("lts_fleet.submitter._acquire_send_lock", return_value="tok-429"), \
             mock.patch("lts_fleet.submitter._release_send_lock"), \
             mock.patch("lts_fleet.submitter.run_managed_subprocess", side_effect=_fake_run):
            st1: dict[str, Any] = {}
            hits1 = sub_mod._check_upstream_conflicts(self.cfg, fake_oma, ["proofs/p429.lean"], fetch_status=st1)
            self.assertEqual(hits1, ["proofs/p429.lean"])
            self.assertTrue(st1["attempted"])
            self.assertFalse(st1["ok"])
            st2: dict[str, Any] = {}
            hits2 = sub_mod._check_upstream_conflicts(self.cfg, fake_oma, ["proofs/p429.lean"], fetch_status=st2)
            self.assertEqual(hits2, ["proofs/p429.lean"])
            self.assertFalse(st2["attempted"])
            self.assertEqual(st2["reason"], "rate_limit_backoff")
            self.assertEqual(st2["rc"], 429)
            fetch_calls = [c for c in calls if "fetch" in c]
            self.assertEqual(len(fetch_calls), 1)
        with sub_mod._UPSTREAM_FETCH_LOCK:
            sub_mod._UPSTREAM_FETCH_LAST_MONO.clear()
            sub_mod._UPSTREAM_FETCH_BACKOFF_UNTIL.clear()

    def test_release_atomic_fifo_ticket_retries_windows_sharing_violation(self) -> None:
        tk = self.cfg.paths.atomic_tickets_dir / "00000000000000000001_123_abcd1234.ticket"
        tk.parent.mkdir(parents=True, exist_ok=True)
        tk.write_text("{}\n", encoding="utf-8")

        real_unlink = Path.unlink
        attempts = 0

        def _flaky_unlink(self_path: Path, *args: Any, **kwargs: Any) -> Any:
            nonlocal attempts
            if self_path == tk:
                attempts += 1
                if attempts <= 3:
                    raise PermissionError(13, "sharing violation")
            return real_unlink(self_path, *args, **kwargs)

        with mock.patch.object(Path, "unlink", _flaky_unlink):
            _release_atomic_fifo_ticket(tk)

        self.assertEqual(attempts, 4)
        self.assertFalse(tk.exists())

    def test_handoff_and_atomic_submit_defer_busy_submitter_checkout_lock(self) -> None:
        from lts_fleet.lean_ops import checkout_sync_lock_path
        from lts_fleet.submitter import _sync_prereqs_to_submitters, handoff_proof
        from lts_fleet.config import file_lock

        stub = _StubBackend(self.cfg)
        w_oma = self.cfg.paths.worker_oma("a")
        sub_oma = self.cfg.paths.submitter_oma("submitter")
        (w_oma / "statements" / "busylk.lean").write_text("theorem S : True := by sorry\n", encoding="utf-8")
        (w_oma / "proofs" / "busylk.lean").write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        (w_oma / "reductions" / "busyat.R1.lean").write_text("def H1 : Prop := True\n", encoding="utf-8")
        (w_oma / "proofs" / "busyat.R1.H1.lean").write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")

        lock_p = checkout_sync_lock_path(self.cfg, sub_oma)
        with file_lock(lock_p, timeout_sec=2.0) as held:
            self.assertTrue(held)
            # Strict mode still returns False when the checkout lock is busy
            self.assertFalse(
                _sync_prereqs_to_submitters(
                    self.cfg,
                    "a",
                    "busylk",
                    defer_busy=False,
                    lock_timeout_sec=0.05,
                )
            )
            # Live handoff_proof and run_atomic_submit succeed immediately without exit 75
            with mock.patch("lts_fleet.submitter._check_upstream_conflicts", return_value=[]), \
                 mock.patch("lts_fleet.submitter.check_local_upstream_merged", return_value=""), \
                 mock.patch("lts_fleet.submitter.find_sibling_batch_hit", return_value=""), \
                 contextlib.redirect_stdout(io.StringIO()):
                t0 = time.monotonic()
                rc_h = handoff_proof(self.cfg, "a", "busylk")
                elapsed_h = time.monotonic() - t0
                t1 = time.monotonic()
                rc_a = run_atomic_submit(self.cfg, "a", ["busyat.R1", "busyat.R1.H1"], verify_only=False)
                elapsed_a = time.monotonic() - t1
            self.assertEqual(rc_h, 0)
            self.assertEqual(rc_a, 0)
            self.assertLess(elapsed_h, 2.0)
            self.assertLess(elapsed_a, 2.0)

        # Once the checkout lock releases, the submitter authoritatively syncs & processes both bundles
        pending_jsons = list(self.cfg.paths.handoff_pending.glob("*.json"))
        self.assertEqual(len(pending_jsons), 2)
        with mock.patch("lts_fleet.submitter.load_backend", return_value=stub), \
             mock.patch("lts_fleet.submitter._check_upstream_conflicts", return_value=[]), \
             mock.patch("lts_fleet.submitter._run_oma_send", return_value=(0, "sent ok")), \
             mock.patch("lts_fleet.submitter.check_live_race_status", return_value=({}, True, "")), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(run_submitter_daemon(self.cfg, sub_name="submitter", once=True), 0)
            self.assertEqual(run_submitter_daemon(self.cfg, sub_name="submitter", once=True), 0)
        self.assertEqual(len(list(self.cfg.paths.handoff_pending.glob("*.json"))), 0)
        self.assertEqual(len(list(self.cfg.paths.handoff_done.glob("*.json"))), 2)

    def test_poison_pill_mo104444_blocked_and_hygiene_cleans_git_lock_during_active_compiles(self) -> None:
        from lts_fleet.claims import RC_TIER3_BLOCKED, claim_problem, is_filtered_target_name, release_problem
        from lts_fleet.hygiene import run_hygiene_tick
        from lts_fleet.safety_triggers import record_safety_trigger_incident

        codex_cfg = FleetConfig(
            {
                "schema_version": 2,
                "github_handle": "testuser",
                "workspace_dir": str(self.ws),
                "pools": [{"name": "cx", "harness": "codex", "model": "default", "worker_names": ["a"]}],
                "submission": {"submitters": 1},
                "aggressiveness": "balanced",
            },
            self.cfg_path,
        )
        self.assertFalse(is_filtered_target_name("mo-104444"))
        self.assertFalse(is_filtered_target_name("mo-104444.R1.H1"))
        r1 = record_safety_trigger_incident(codex_cfg, target_id="mo-104444", harness="codex", model="default", trigger_type="cyber", worker="a", session_id="s1")
        r2 = record_safety_trigger_incident(codex_cfg, target_id="mo-104444", harness="codex", model="default", trigger_type="cyber", worker="b", session_id="s2")
        self.assertTrue(r1["ok"] and not r1["active_block"] and r2["ok"] and r2["active_block"])
        self.assertFalse(is_filtered_target_name("mo-104444"))
        self.assertTrue(is_filtered_target_name("mo-104444", cfg=codex_cfg, harness="codex"))
        self.assertTrue(is_filtered_target_name("mo-104444", cfg=codex_cfg, harness="claude-code"))
        self.assertFalse(is_filtered_target_name("mo-104444", cfg=codex_cfg, harness="gemini-cli"))
        self.assertFalse(is_filtered_target_name("mo-104444.R1.H1", cfg=codex_cfg, harness="codex"))
        cres = claim_problem(codex_cfg, "a", "mo-104444", skip_remote_check=True)
        self.assertFalse(cres.ok)
        self.assertEqual(cres.exit_code, RC_TIER3_BLOCKED)
        cres_allow = claim_problem(codex_cfg, "a", "mo-104444", allow_tier3=True, skip_remote_check=True)
        self.assertTrue(cres_allow.ok, cres_allow.message)
        release_problem(codex_cfg, "a", "mo-104444")

        git_dir = self.cfg.paths.oma_root / ".git"
        git_dir.mkdir(parents=True, exist_ok=True)
        shallow_lock = git_dir / "shallow.lock"
        shallow_lock.write_text("stale-content", encoding="utf-8")
        old_ts = time.time() - 1900.0
        os.utime(shallow_lock, (old_ts, old_ts))

        host = HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0)
        # While send_lock is live, shallow.lock must remain untouched
        with mock.patch("lts_fleet.setup_init._is_provision_lock_live", return_value=(False, "")), \
             mock.patch("lts_fleet.hygiene._is_send_lock_live", return_value=True), \
             mock.patch("lts_fleet.hygiene._has_live_compile_slots", return_value=True), \
             mock.patch("lts_fleet.overseer.probe_host", return_value=host), \
             mock.patch("lts_fleet.overseer.check_live_race_status", return_value=({}, True, "")):
            run_hygiene_tick(self.cfg, state={})
        self.assertTrue(shallow_lock.exists(), "send_live must protect shallow.lock")

        # While compile slots are busy, shallow.lock is spared; once idle, >1800s stale git lock is cleaned
        with mock.patch("lts_fleet.setup_init._is_provision_lock_live", return_value=(False, "")), \
             mock.patch("lts_fleet.hygiene._is_send_lock_live", return_value=False), \
             mock.patch("lts_fleet.hygiene._has_live_compile_slots", return_value=True), \
             mock.patch("lts_fleet.overseer.probe_host", return_value=host), \
             mock.patch("lts_fleet.overseer.check_live_race_status", return_value=({}, True, "")):
            run_hygiene_tick(self.cfg, state={})
        self.assertTrue(shallow_lock.exists(), "active compile slots must protect shallow.lock")

        with mock.patch("lts_fleet.setup_init._is_provision_lock_live", return_value=(False, "")), \
             mock.patch("lts_fleet.hygiene._is_send_lock_live", return_value=False), \
             mock.patch("lts_fleet.hygiene._has_live_compile_slots", return_value=False), \
             mock.patch("lts_fleet.overseer.probe_host", return_value=host), \
             mock.patch("lts_fleet.overseer.check_live_race_status", return_value=({}, True, "")):
            res = run_hygiene_tick(self.cfg, state={})
        self.assertFalse(shallow_lock.exists(), "idle hygiene tick must clean >1800s stale git lock")
        self.assertIn(
            "open-math-agents:shallow.lock",
            (res.get("hygiene") or {}).get("cleaned_git_locks") or [],
        )

    def test_submitter_materialize_cached_batch_item_real_git_repo(self) -> None:
        import base64
        import hashlib
        import shutil
        from lts_fleet.submitter import _materialize_cached_batch_item

        git_bin = shutil.which("git")
        self.assertIsNotNone(git_bin, "git binary required for git hash-object -w test")
        sub_oma = self.cfg.paths.submitter_oma("submitter")
        subprocess.run([git_bin, "init", str(sub_oma)], check=True, capture_output=True)
        blob_bytes = b"theorem OMA.solution : True := trivial\n"
        blob_sha = hashlib.sha1(f"blob {len(blob_bytes)}\0".encode("ascii") + blob_bytes).hexdigest()
        entry = {
            "item_id": "gitmat",
            "rel_path": "proofs/gitmat.lean",
            "blob_sha": blob_sha,
            "blob_b64": base64.b64encode(blob_bytes).decode("ascii"),
            "queue_row": f"1000\tproofs/gitmat.lean\t{blob_sha}\tgitmat\tnone",
        }
        row = _materialize_cached_batch_item(self.cfg, sub_oma, entry, lease_token="lease-git-1")
        cols = row.split("\t")
        self.assertEqual(len(cols), 5)
        self.assertEqual(cols[1], "proofs/gitmat.lean")
        self.assertEqual(cols[2], blob_sha)
        self.assertEqual(cols[4], "lease-git-1")
        self.assertEqual((sub_oma / ".oma" / "batch" / "files" / blob_sha).read_bytes(), blob_bytes)
        self.assertTrue((sub_oma / ".oma" / "batch" / "beats" / "lease-git-1").is_file())
        self.assertIn(f"proofs/gitmat.lean\t{blob_sha}", (sub_oma / ".oma" / "batch" / "queue.tsv").read_text(encoding="utf-8"))
        cat_res = subprocess.run(
            [git_bin, "-C", str(sub_oma), "cat-file", "-t", blob_sha],
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertEqual(cat_res.stdout.strip(), "blob")

        # Tampered blob_sha must fail loudly rather than writing a mismatched object
        bad_entry = dict(entry, blob_sha="0" * 40)
        with self.assertRaises(ValueError):
            _materialize_cached_batch_item(self.cfg, sub_oma, bad_entry)

    def test_submitter_send_lock_contention_and_release(self) -> None:
        from lts_fleet.submitter import _acquire_send_lock, _release_send_lock

        tok1 = _acquire_send_lock(self.cfg, "submitter")
        self.assertIsNotNone(tok1)
        # Second concurrent acquirer must be blocked while tok1 holds send.lock
        self.assertIsNone(_acquire_send_lock(self.cfg, "submitter-2"))
        # Wrong token must not release tok1
        _release_send_lock(self.cfg, "wrong-token")
        self.assertIsNone(_acquire_send_lock(self.cfg, "submitter-2"))
        _release_send_lock(self.cfg, tok1)

        tok2 = _acquire_send_lock(self.cfg, "submitter-2")
        self.assertIsNotNone(tok2)
        _release_send_lock(self.cfg, tok2)

        # Dead-PID send.lock with mismatched boot_id is reaped safely without calling os.kill
        self.cfg.paths.send_lock.write_text(
            json.dumps({"sub": "dead", "pid": 99999999, "boot_id": "dead-boot", "proc_start": "dead", "token": "old"}),
            encoding="utf-8",
        )
        tok3 = _acquire_send_lock(self.cfg, "submitter")
        self.assertIsNotNone(tok3)
        _release_send_lock(self.cfg, tok3)

    def test_submitter_prune_conflicted_atomic_rows_before_send(self) -> None:
        from lts_fleet.submitter import _prune_conflicted_atomic_rows_before_send

        sub_oma = self.cfg.paths.submitter_oma("submitter")
        bdir = sub_oma / ".oma" / "batch"
        beats_dir = bdir / "beats"
        leases_dir = sub_oma / ".oma" / "leases"
        beats_dir.mkdir(parents=True, exist_ok=True)
        leases_dir.mkdir(parents=True, exist_ok=True)
        (bdir / "queue.tsv").write_text(
            "\n".join(
                [
                    "1000\treductions/prunep.R1.lean\t" + ("a" * 40) + "\tprunep.R1\tlease-r1",
                    "1001\tproofs/prunep.R1.H1.lean\t" + ("b" * 40) + "\tprunep.R1.H1\tlease-h1",
                    "1002\tproofs/keepok.lean\t" + ("c" * 40) + "\tkeepok\tlease-keep",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        for lk in ("lease-r1", "lease-h1", "lease-keep"):
            (beats_dir / lk).write_text("1000\n", encoding="utf-8")
        (leases_dir / "prunep.R1").write_text("lease-r1\n", encoding="utf-8")
        (leases_dir / "prunep.R1.H1").write_text("lease-h1\n", encoding="utf-8")
        (leases_dir / "keepok").write_text("lease-keep\n", encoding="utf-8")

        dropped_out: list[str] = []
        with mock.patch(
            "lts_fleet.submitter._check_upstream_conflicts",
            return_value=["reductions/prunep.R1.lean"],
        ), mock.patch("lts_fleet.submitter.release_desk_lease") as m_rel:
            conflicts = _prune_conflicted_atomic_rows_before_send(
                self.cfg,
                sub_oma,
                sub_name="submitter",
                dropped_out=dropped_out,
            )
        self.assertEqual(conflicts, ["reductions/prunep.R1.lean"])
        self.assertEqual(set(dropped_out), {"reductions/prunep.R1.lean", "proofs/prunep.R1.H1.lean"})
        remaining = (bdir / "queue.tsv").read_text(encoding="utf-8")
        self.assertIn("proofs/keepok.lean", remaining)
        self.assertNotIn("prunep.R1", remaining)
        self.assertTrue((beats_dir / "lease-keep").is_file())
        self.assertFalse((beats_dir / "lease-r1").exists())
        self.assertFalse((beats_dir / "lease-h1").exists())
        self.assertTrue(any("prunep.R1.H1" in p.name for p in self.cfg.paths.handoff_raced.glob("*.json")))
        released_tokens = {c.args[0] for c in m_rel.call_args_list}
        self.assertEqual(released_tokens, {"lease-r1", "lease-h1"})

    def test_submitter_recover_orphaned_processing_atomic_multi_and_orphan_grace(self) -> None:
        from lts_fleet.submitter import _ORPHAN_STAGE_GRACE_SEC, _recover_orphaned_processing

        sub_oma = self.cfg.paths.submitter_oma("submitter")
        bdir = sub_oma / ".oma" / "batch"
        (bdir / "queue.tsv").write_text(
            "\n".join(
                [
                    "1000\treductions/amdone.R1.lean\t" + ("a" * 40) + "\tamdone.R1\tnone",
                    "1001\tproofs/amdone.R1.H1.lean\t" + ("b" * 40) + "\tamdone.R1.H1\tnone",
                    "1002\treductions/ampart.R1.lean\t" + ("c" * 40) + "\tampart.R1\tnone",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        # Complete atomic_multi already queued -> promoted to done/
        full_name = "100_1_full_a_amdone.json"
        (self.cfg.paths.handoff_processing / f"submitter__{full_name}").write_text(
            json.dumps(
                {
                    "bundle_type": "atomic_multi",
                    "items": [
                        {"problem": "amdone.R1", "kind": "reduction"},
                        {"problem": "amdone.R1.H1", "kind": "proof"},
                    ],
                }
            ),
            encoding="utf-8",
        )
        # Incomplete atomic_multi (missing proof row) -> recovered to pending/
        part_name = "101_1_part_a_ampart.json"
        (self.cfg.paths.handoff_processing / f"submitter__{part_name}").write_text(
            json.dumps(
                {
                    "bundle_type": "atomic_multi",
                    "items": [
                        {"problem": "ampart.R1", "kind": "reduction"},
                        {"problem": "ampart.R1.H1", "kind": "proof"},
                    ],
                }
            ),
            encoding="utf-8",
        )
        # Pending orphan files: fresh unreferenced kept, aged referenced kept, aged unreferenced deleted
        fresh_orphan = self.cfg.paths.handoff_pending / "fresh_orphan.lean"
        fresh_orphan.write_text("-- fresh", encoding="utf-8")
        aged_ref = self.cfg.paths.handoff_pending / "aged_ref.lean"
        aged_ref.write_text("-- referenced", encoding="utf-8")
        aged_ref_json = self.cfg.paths.handoff_pending / "aged_ref_holder.json"
        aged_ref_json.write_text(json.dumps({"problem": "refp", "proof_stage": "aged_ref.lean"}), encoding="utf-8")
        aged_lean = self.cfg.paths.handoff_pending / "aged_unreferenced.lean"
        aged_lean.write_text("-- old", encoding="utf-8")
        aged_tmp = self.cfg.paths.handoff_pending / "aged_unreferenced.json.tmp"
        aged_tmp.write_text("{", encoding="utf-8")
        old_ts = time.time() - (_ORPHAN_STAGE_GRACE_SEC + 60.0)
        for fp in (aged_ref, aged_lean, aged_tmp):
            os.utime(fp, (old_ts, old_ts))

        with contextlib.redirect_stdout(io.StringIO()):
            rec = _recover_orphaned_processing(self.cfg, "submitter", sub_oma)
        self.assertEqual(rec["promoted"], [full_name])
        self.assertEqual(rec["recovered"], [part_name])
        self.assertTrue((self.cfg.paths.handoff_done / full_name).is_file())
        self.assertTrue((self.cfg.paths.handoff_pending / part_name).is_file())
        self.assertTrue(fresh_orphan.is_file())
        self.assertTrue(aged_ref.is_file())
        self.assertFalse(aged_lean.exists())
        self.assertFalse(aged_tmp.exists())

    def test_submitter_infra_requeue_waiting_pr_inject_failed_cooldown_and_sha_mismatch(self) -> None:
        import re
        from lts_fleet.submitter import _INFRA_REQUEUE_RE, _MAX_TRANSIENT_RETRIES

        for msg in (
            "cannot read a complete batch",
            "another tools/oma.sh in this clone is using the batch",
            "SLOT_WAIT_TIMEOUT: busy",
            "TRANSFER_BATCH_INJECT_FAILED: invalid row",
        ):
            self.assertIsNotNone(_INFRA_REQUEUE_RE.search(msg), msg)

        stub = _StubBackend(self.cfg)
        w_oma = self.cfg.paths.worker_oma("a")
        sub_oma = self.cfg.paths.submitter_oma("submitter")

        # 1) Single-proof SHA256 mismatch -> quarantined in failed/ with SHA256_MISMATCH
        p_sha = w_oma / "proofs" / "shabad.lean"
        p_sha.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(handoff_proof(self.cfg, "a", "shabad"), 0)
        staged_sha = next(self.cfg.paths.handoff_pending.glob("*shabad*.lean"))
        staged_sha.write_text("theorem OMA.solution : True := by trivial\n", encoding="utf-8")
        with mock.patch("lts_fleet.submitter.load_backend", return_value=stub), \
             mock.patch("lts_fleet.submitter.check_live_race_status", return_value=({}, True, "")), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(run_submitter_daemon(self.cfg, sub_name="submitter", once=True), 0)
        sha_logs = list(self.cfg.paths.handoff_failed.glob("*shabad*.log"))
        self.assertEqual(len(sha_logs), 1)
        self.assertIn("SHA256_MISMATCH", sha_logs[0].read_text(encoding="utf-8"))

        # 2) "already has it waiting in #<n>" -> moved to raced/ with submit_raced_pr
        p_wait = w_oma / "proofs" / "waitpr.lean"
        p_wait.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(handoff_proof(self.cfg, "a", "waitpr"), 0)
        stub.verify_handler = lambda _req: VerifyResult(0, 0.01, 0.0, "already has it waiting in #42", "stub-remote")
        with mock.patch("lts_fleet.submitter.load_backend", return_value=stub), \
             mock.patch("lts_fleet.submitter.check_live_race_status", return_value=({}, True, "")), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(run_submitter_daemon(self.cfg, sub_name="submitter", once=True), 0)
        self.assertTrue(any("waitpr" in p.name for p in self.cfg.paths.handoff_raced.glob("*.json")))
        self.assertFalse(any("waitpr" in p.name for p in self.cfg.paths.handoff_done.glob("*.json")))
        res_rows = [
            json.loads(ln)
            for ln in self.cfg.paths.handoff_results.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        self.assertTrue(any(r.get("event") == "submit_raced_pr" and r.get("problem") == "waitpr" for r in res_rows))

        # 3) TRANSFER_BATCH_INJECT_FAILED requeues up to _MAX_TRANSIENT_RETRIES, then quarantines preserving lease
        p_inj = w_oma / "proofs" / "injfail.lean"
        p_inj.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        lease_dir = w_oma / ".oma" / "leases"
        lease_dir.mkdir(parents=True, exist_ok=True)
        (lease_dir / "injfail").write_text("lease-inj-1\n", encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(handoff_proof(self.cfg, "a", "injfail"), 0)
        stub.verify_handler = lambda _req: VerifyResult(1, 0.01, 0.0, "TRANSFER_BATCH_INJECT_FAILED: bad row", "stub-remote")
        with mock.patch("lts_fleet.submitter.load_backend", return_value=stub), \
             mock.patch("lts_fleet.submitter.check_live_race_status", return_value=({}, True, "")), \
             mock.patch("lts_fleet.submitter.release_desk_lease") as m_inj_rel, \
             contextlib.redirect_stdout(io.StringIO()):
            for attempt in range(_MAX_TRANSIENT_RETRIES):
                self.assertEqual(run_submitter_daemon(self.cfg, sub_name="submitter", once=True), 0)
                pend_jsons = list(self.cfg.paths.handoff_pending.glob("*injfail*.json"))
                self.assertEqual(len(pend_jsons), 1)
                self.assertEqual(json.loads(pend_jsons[0].read_text(encoding="utf-8"))["_retries"], attempt + 1)
            # Final attempt exhausts retries -> quarantine_needs_attention with lease preserved
            self.assertEqual(run_submitter_daemon(self.cfg, sub_name="submitter", once=True), 0)
        m_inj_rel.assert_not_called()
        fail_json = next(self.cfg.paths.handoff_failed.glob("*injfail*.json"))
        fail_meta = json.loads(fail_json.read_text(encoding="utf-8"))
        self.assertEqual(fail_meta["_status"], "quarantine_needs_attention")
        self.assertEqual(fail_meta["_reason"], "TRANSFER_BATCH_INJECT_FAILED")
        self.assertTrue(fail_meta["_lease_preserved"])

        # 4) Adaptive send_cooldown backoff (send failure exponential backoff + site hold >= 900s)
        q_path = sub_oma / ".oma" / "batch" / "queue.tsv"
        q_path.write_text("1000\tproofs/cdtest.lean\t" + ("d" * 40) + "\tcdtest\tnone\n", encoding="utf-8")
        clock = [1000.0]
        send_calls = {"n": 0}
        stop_file = self.cfg.paths.daemons_dir / "submitter.stop"
        my_stop_payload = json.dumps(
            {"pid": os.getpid(), "boot_id": host_boot_id(), "proc_start": process_start_id(os.getpid())}
        )

        def _fake_sleep(sec: float) -> None:
            clock[0] += max(0.01, float(sec))

        def _fake_send(*_a, **_kw) -> tuple[int, str]:
            send_calls["n"] += 1
            if send_calls["n"] == 1:
                return 1, "transient network error"
            if send_calls["n"] == 2:
                return 1, "still failing"
            stop_file.write_text(my_stop_payload, encoding="utf-8")
            return 0, "waits until tomorrow"

        buf = io.StringIO()
        with mock.patch("lts_fleet.submitter.load_backend", return_value=stub), \
             mock.patch("lts_fleet.submitter._run_oma_send", side_effect=_fake_send), \
             mock.patch("lts_fleet.submitter._prune_conflicted_atomic_rows_before_send", return_value=[]), \
             mock.patch("lts_fleet.submitter.time.monotonic", side_effect=lambda: clock[0]), \
             mock.patch("lts_fleet.submitter.time.sleep", side_effect=_fake_sleep), \
             mock.patch("lts_fleet.submitter.random.uniform", return_value=1.0), \
             contextlib.redirect_stdout(buf):
            self.assertEqual(run_submitter_daemon(self.cfg, sub_name="submitter", once=False), 0)
        stop_file.unlink(missing_ok=True)
        cooldowns = [int(m.group(1)) for m in re.finditer(r"next_cooldown=(\d+)s", buf.getvalue())]
        self.assertEqual(cooldowns[:3], [60, 120, 900], buf.getvalue())

    def test_remote_offline_check_only_verify_stages_local_batch_and_blob(self) -> None:
        stub = _StubBackend(self.cfg)
        stub.offline_check_only_verify = True
        w_oma = self.cfg.paths.worker_oma("a")
        sub_oma = self.cfg.paths.submitter_oma("submitter")
        sub_oma.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "-C", str(sub_oma), "init", "-q"], check=True)
        proof_bytes = b"theorem OMA.solution : True := trivial\n"
        (w_oma / "proofs" / "offcheck.lean").write_bytes(proof_bytes)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(handoff_proof(self.cfg, "a", "offcheck"), 0)
        seen_check_only: list[bool] = []

        def _handler(req: VerifyRequest) -> VerifyResult:
            seen_check_only.append(bool(req.check_only))
            return VerifyResult(0, 0.02, 0.0, "ACCEPTED", "stub-remote", node_id="n1", transfer_batch=None)

        stub.verify_handler = _handler
        with mock.patch("lts_fleet.submitter.load_backend", return_value=stub), \
             mock.patch("lts_fleet.submitter.check_live_race_status", return_value=({}, True, "")), \
             mock.patch("lts_fleet.submitter._prune_conflicted_atomic_rows_before_send", return_value=[]), \
             mock.patch("lts_fleet.submitter._run_oma_send", return_value=(0, "sent ok")), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(run_submitter_daemon(self.cfg, sub_name="submitter", once=True), 0)
        self.assertEqual(seen_check_only, [True])
        self.assertTrue(any("offcheck" in p.name for p in self.cfg.paths.handoff_done.glob("*.json")))
        q_tsv = sub_oma / ".oma" / "batch" / "queue.tsv"
        self.assertTrue(q_tsv.is_file())
        q_txt = q_tsv.read_text(encoding="utf-8")
        self.assertIn("\tproofs/offcheck.lean\t", q_txt)
        blob_sha = q_txt.strip().splitlines()[-1].split("\t")[2]
        blob_file = sub_oma / ".oma" / "batch" / "files" / blob_sha
        self.assertTrue(blob_file.is_file())
        self.assertEqual(blob_file.read_bytes(), proof_bytes)

    def test_remote_verify_only_uses_worker_checkout_and_lock_busy_requeue_backs_off(self) -> None:
        import threading
        from lts_fleet.config import file_lock
        from lts_fleet.submitter import (
            _process_atomic_multi_bundle,
            checkout_sync_lock_path,
            run_atomic_submit,
        )

        # 1) Remote verify_only uses worker checkout directly without touching submitter's checkout lock
        stub = _StubBackend(self.cfg)
        w_oma = self.cfg.paths.worker_oma("a")
        w_fc = self.cfg.paths.worker_fc("a")
        w_fc.mkdir(parents=True, exist_ok=True)
        sub_oma = self.cfg.paths.submitter_oma("submitter")
        sub_fc = self.cfg.paths.submitter_fc("submitter")
        sub_oma.mkdir(parents=True, exist_ok=True)
        sub_fc.mkdir(parents=True, exist_ok=True)
        (sub_oma / "proofs").mkdir(parents=True, exist_ok=True)
        (sub_oma / "reductions").mkdir(parents=True, exist_ok=True)
        proof_bytes = b"theorem OMA.solution : True := trivial\n"
        worker_proof = w_oma / "proofs" / "vonly_remote.lean"
        worker_proof.write_bytes(proof_bytes)

        seen_reqs: list[VerifyRequest] = []

        def _vo_handler(req: VerifyRequest) -> VerifyResult:
            seen_reqs.append(req)
            return VerifyResult(0, 0.01, 0.0, "ACCEPTED", "stub-remote")

        stub.verify_handler = _vo_handler

        sub_lock_path = checkout_sync_lock_path(self.cfg, sub_oma)
        vo_rc: list[int] = []
        hold_evt = threading.Event()
        release_evt = threading.Event()

        def _hold_submitter_lock() -> None:
            with file_lock(sub_lock_path, timeout_sec=5.0) as locked:
                self.assertTrue(locked)
                hold_evt.set()
                release_evt.wait(timeout=10.0)

        holder = threading.Thread(target=_hold_submitter_lock, daemon=True)
        holder.start()
        self.assertTrue(hold_evt.wait(timeout=5.0))
        try:
            with mock.patch("lts_fleet.submitter.load_backend", return_value=stub), \
                 mock.patch("lts_fleet.submitter._call_run_upstream_lint", return_value=(0, "")), \
                 mock.patch("lts_fleet.submitter._check_upstream_conflicts", return_value=[]), \
                 mock.patch("lts_fleet.submitter._sync_prereqs_to_submitters", side_effect=AssertionError("must not sync submitter")), \
                 mock.patch("lts_fleet.submitter._acquire_atomic_fifo_ticket", side_effect=AssertionError("remote verify_only must not consume submitter FIFO slot")), \
                 contextlib.redirect_stdout(io.StringIO()):
                vo_rc.append(run_atomic_submit(self.cfg, "a", ["vonly_remote"], verify_only=True))
        finally:
            release_evt.set()
            holder.join(timeout=5.0)

        self.assertEqual(vo_rc, [0])
        self.assertEqual(len(seen_reqs), 1)
        self.assertEqual(seen_reqs[0].oma_dir, w_oma)
        self.assertEqual(seen_reqs[0].proof_path, worker_proof)
        self.assertTrue(seen_reqs[0].check_only)
        self.assertTrue(worker_proof.is_file())
        self.assertEqual(worker_proof.read_bytes(), proof_bytes)

        # 2) CHECKOUT_SYNC_LOCK_BUSY requeues with backoff and allows >4 retries (up to 12)
        import hashlib

        def _run_lock_busy_bundle(initial_retries: int) -> dict[str, Any]:
            tag = f"179900000{initial_retries}_1234_abc123_solver-a_busyroot__atomic"
            staged_lean = self.cfg.paths.handoff_pending / f"{tag}_00_busyroot.lean"
            staged_lean.write_bytes(proof_bytes)
            orig_name = f"{tag}.json"
            claimed_json = self.cfg.paths.handoff_processing / orig_name
            meta_obj: dict[str, Any] = {
                "bundle_type": "atomic_multi",
                "problem": "busyroot",
                "root": "busyroot",
                "worker": "solver-a",
                "solver": "a",
                "items": [
                    {
                        "problem": "busyroot",
                        "kind": "proof",
                        "stage_file": staged_lean.name,
                        "sha256": hashlib.sha256(proof_bytes).hexdigest(),
                        "bytes": len(proof_bytes),
                        "lease": "",
                    }
                ],
            }
            if initial_retries:
                meta_obj["_retries"] = initial_retries
            claimed_json.write_text(json.dumps(meta_obj), encoding="utf-8")

            lock_ctx = mock.MagicMock()
            lock_ctx.__enter__.return_value = False
            lock_ctx.__exit__.return_value = False
            with mock.patch("lts_fleet.submitter._check_upstream_conflicts", return_value=[]), \
                 mock.patch("lts_fleet.submitter.check_live_race_status", return_value=({}, True, "")), \
                 mock.patch("lts_fleet.submitter.file_lock", return_value=lock_ctx), \
                 contextlib.redirect_stdout(io.StringIO()):
                sent, failed_flag = _process_atomic_multi_bundle(
                    self.cfg,
                    stub,
                    "submitter",
                    sub_oma,
                    sub_fc,
                    claimed_json,
                    orig_name,
                    meta_obj,
                )
            self.assertEqual((sent, failed_flag), (False, False))
            requeued = self.cfg.paths.handoff_pending / orig_name
            self.assertTrue(requeued.is_file())
            self.assertTrue((self.cfg.paths.handoff_pending / staged_lean.name).is_file())
            data = json.loads(requeued.read_text(encoding="utf-8"))
            requeued.unlink(missing_ok=True)
            (self.cfg.paths.handoff_pending / staged_lean.name).unlink(missing_ok=True)
            return data

        now_before = time.time()
        requeued_1 = _run_lock_busy_bundle(0)
        self.assertEqual(requeued_1["_retries"], 1)
        self.assertGreater(requeued_1["_next_retry_epoch"], now_before)

        now_before_5 = time.time()
        requeued_5 = _run_lock_busy_bundle(4)
        self.assertEqual(requeued_5["_retries"], 5)
        self.assertGreater(requeued_5["_next_retry_epoch"], now_before_5)

        # 3) Pending handoff aging promotes deep proofs >= 600s old ahead of newer atomic bundles
        from lts_fleet.submitter import _pending_handoff_sort_key

        atomic_p = Path("1799000100_1_a_solver-a_foo__atomic.json")
        deep_p = Path("1799000050_1_a_solver-a_bar.R2.H3.json")
        # Fresh: atomic bundle (depth 0) sorts ahead of .R2.H3 proof (depth 1)
        self.assertLess(
            _pending_handoff_sort_key(atomic_p, 1799000120.0),
            _pending_handoff_sort_key(deep_p, 1799000120.0),
        )
        # Aged >= 600s: .R2.H3 proof is promoted to depth 0 and sorts ahead of newer atomic bundle
        self.assertEqual(_pending_handoff_sort_key(deep_p, 1799000700.0)[0], 0)
        self.assertLess(
            _pending_handoff_sort_key(deep_p, 1799000700.0),
            _pending_handoff_sort_key(atomic_p, 1799000700.0),
        )

    def test_dynamic_submitters_bounds_and_elastic_hygiene_scaling(self) -> None:
        from lts_fleet.config import MAX_SUBMITTERS
        from lts_fleet.hygiene import _reconcile_elastic_submitters

        self.assertEqual(MAX_SUBMITTERS, MAX_WORKERS)
        rem_24 = FleetConfig(
            {
                "schema_version": 2,
                "workspace_dir": str(self.ws / "rem24"),
                "pools": [{"name": "p1", "workers": 12}, {"name": "p2", "workers": 12}],
                "backend": {"provider": "ssh"},
                "submission": {"submitters": "auto"},
            },
            self.ws / "rem24" / "fleet.config.json",
        )
        rem_24.paths.ensure_runtime_dirs()
        self.assertEqual(rem_24.submitter_auto_bounds, (6, 24))
        self.assertEqual(rem_24.submitter_count, 6)

        with mock.patch("lts_fleet.resources.compute_budget", return_value=mock.Mock(max_concurrent_compiles=4)):
            loc_24 = FleetConfig(
                {
                    "schema_version": 2,
                    "workspace_dir": str(self.ws / "loc24"),
                    "pools": [{"name": "p1", "workers": 24}],
                    "backend": {"provider": "local"},
                    "submission": {"submitters": "auto"},
                },
                self.ws / "loc24" / "fleet.config.json",
            )
            self.assertEqual(loc_24.submitter_auto_bounds, (4, 4))

        def _recs(n: int) -> list[dict[str, Any]]:
            return [
                {"name": ("submitter" if i == 1 else f"submitter-{i}"), "kind": "submitter", "running": True}
                for i in range(1, n + 1)
            ]

        now_t = 1799100000.0
        # 0) Same-root chained pending tickets behind active processing root must NOT scale up
        (rem_24.paths.handoff_processing / f"submitter__{int(now_t) - 60}_0_a_solver-a_oeis-a999__atomic.json").write_text(
            json.dumps({"problem_id": "oeis-a999.R1.H1"}), encoding="utf-8"
        )
        for idx in range(8):
            (rem_24.paths.handoff_pending / f"{int(now_t) - 20}_{idx}_a_solver-a_oeis-a999.R1.H{idx + 2}.json").write_text(
                json.dumps({"problem_id": f"oeis-a999.R1.H{idx + 2}"}), encoding="utf-8"
            )
        with mock.patch("lts_fleet.daemon_ctl.list_managed_daemon_records", return_value=_recs(6)), \
             mock.patch("lts_fleet.daemon_ctl.up_fleet", return_value={"ok": True}) as m_up_same:
            r_same = _reconcile_elastic_submitters(rem_24, now=now_t, halt={}, prov_live=False)
        self.assertNotEqual(r_same.get("action"), "scale_up")
        m_up_same.assert_not_called()
        for pf in list(rem_24.paths.handoff_pending.glob("*.json")) + list(rem_24.paths.handoff_processing.glob("*.json")):
            pf.unlink()

        # 1) Scale UP proportionally on distinct-root actionable backlog (6 processing + 6 pending -> step=3 => 9)
        for idx in range(6):
            (rem_24.paths.handoff_processing / f"submitter__{int(now_t) - 60}_{idx}_a_solver-a_busy{idx}.json").write_text(
                json.dumps({"problem_id": f"oeis-b100{idx}"}), encoding="utf-8"
            )
            (rem_24.paths.handoff_pending / f"{int(now_t) - 60}_{idx}_a_solver-a_p{idx}.json").write_text(
                json.dumps({"problem_id": f"oeis-a100{idx}"}), encoding="utf-8"
            )

        fake_host = mock.Mock(avail_ram_gb=40.0, total_ram_gb=64.0)
        fake_budget = mock.Mock(reserve_ram_gb=8.0)
        with mock.patch("lts_fleet.daemon_ctl.list_managed_daemon_records", return_value=_recs(6)), \
             mock.patch("lts_fleet.daemon_ctl.up_fleet", return_value={"ok": True}) as m_up, \
             mock.patch("lts_fleet.resources.probe_host", return_value=fake_host), \
             mock.patch("lts_fleet.hygiene.compute_budget", return_value=fake_budget):
            r_up = _reconcile_elastic_submitters(rem_24, now=now_t, halt={}, prov_live=False)
        self.assertEqual(r_up["action"], "scale_up")
        self.assertEqual((r_up["from"], r_up["to"]), (6, 9))
        self.assertEqual(rem_24.submitter_count, 9)
        m_up.assert_called_once()

        # 2) Clear pending & processing, start idle timer
        for pf in list(rem_24.paths.handoff_pending.glob("*.json")) + list(rem_24.paths.handoff_processing.glob("*.json")):
            pf.unlink()
        with mock.patch("lts_fleet.daemon_ctl.list_managed_daemon_records", return_value=_recs(9)):
            r_idle = _reconcile_elastic_submitters(rem_24, now=now_t + 100.0, halt={}, prov_live=False)
        self.assertEqual(r_idle["action"], "idle_timer_started")

        # 3) Defer scale DOWN when submitter-9 has an unsent row in queue.tsv (after 5m idle)
        s9_batch = rem_24.paths.submitter_oma("submitter-9") / ".oma" / "batch"
        s9_batch.mkdir(parents=True, exist_ok=True)
        (s9_batch / "queue.tsv").write_text("1000\tproofs/x.lean\t" + ("a" * 40) + "\tx\tnone\n", encoding="utf-8")
        with mock.patch("lts_fleet.daemon_ctl.list_managed_daemon_records", return_value=_recs(9)), \
             mock.patch("lts_fleet.daemon_ctl.stop_named_daemon") as m_stop:
            r_def = _reconcile_elastic_submitters(rem_24, now=now_t + 450.0, halt={}, prov_live=False)
        self.assertEqual(r_def["action"], "scale_down_deferred_unsent")
        self.assertEqual(r_def["submitter"], "submitter-9")
        m_stop.assert_not_called()

        # 4) Once queue.tsv is empty, scale DOWN cleanly via stop_named_daemon
        (s9_batch / "queue.tsv").write_text("", encoding="utf-8")
        with mock.patch("lts_fleet.daemon_ctl.list_managed_daemon_records", return_value=_recs(9)), \
             mock.patch("lts_fleet.daemon_ctl.stop_named_daemon", return_value={"ok": True}) as m_stop2:
            r_dn = _reconcile_elastic_submitters(rem_24, now=now_t + 500.0, halt={}, prov_live=False)
        self.assertEqual(r_dn["action"], "scale_down")
        self.assertEqual((r_dn["from"], r_dn["to"], r_dn["stopped"]), (9, 8, "submitter-9"))
        self.assertEqual(rem_24.submitter_count, 8)
        m_stop2.assert_called_once_with(rem_24, "submitter-9", timeout_sec=15.0)

        # 5) Unmocked stop_named_daemon validation & missing-record path (regression for missing `import re`)
        from lts_fleet import daemon_ctl

        st_missing = daemon_ctl.stop_named_daemon(rem_24, "submitter-12")
        self.assertTrue(st_missing["ok"])
        self.assertEqual(st_missing["status"], "already_stopped")
        st_bad = daemon_ctl.stop_named_daemon(rem_24, "../bad")
        self.assertFalse(st_bad["ok"])
        self.assertEqual(st_bad["status"], "invalid_name")

        # 6) Orphaned excess submitters above elastic count=10 skip busy submitter-12, reap idle submitter-11, then reap submitter-12 once empty
        es_path = rem_24.paths.elastic_submitters_file
        es_path.write_text(json.dumps({"count": 10, "base": 6, "ceiling": 24, "last_scale_epoch": now_t, "idle_since_epoch": now_t}), encoding="utf-8")
        s12_batch = rem_24.paths.submitter_oma("submitter-12") / ".oma" / "batch"
        s12_batch.mkdir(parents=True, exist_ok=True)
        (s12_batch / "queue.tsv").write_text("1000\tproofs/y.lean\t" + ("b" * 40) + "\ty\tnone\n", encoding="utf-8")
        with mock.patch("lts_fleet.daemon_ctl.list_managed_daemon_records", return_value=_recs(12)), \
             mock.patch("lts_fleet.daemon_ctl.stop_named_daemon", return_value={"ok": True}) as m_reap_def:
            r_keep = _reconcile_elastic_submitters(rem_24, now=now_t + 900.0, halt={}, prov_live=False)
        self.assertEqual(r_keep["action"], "reaped_orphans")
        self.assertEqual(r_keep["stopped"], ["submitter-11"])
        self.assertEqual([c.args[1] for c in m_reap_def.call_args_list], ["submitter-11"])

        (s12_batch / "queue.tsv").write_text("", encoding="utf-8")
        with mock.patch("lts_fleet.daemon_ctl.list_managed_daemon_records", return_value=_recs(12)), \
             mock.patch("lts_fleet.daemon_ctl.stop_named_daemon", return_value={"ok": True}) as m_reap_ok:
            r_reap = _reconcile_elastic_submitters(rem_24, now=now_t + 905.0, halt={}, prov_live=False)
        self.assertEqual(r_reap["action"], "reaped_orphans")
        self.assertEqual(r_reap["stopped"], ["submitter-12", "submitter-11"])
        self.assertEqual([c.args[1] for c in m_reap_ok.call_args_list], ["submitter-12", "submitter-11"])

        # 7) daemon_status marks live excess submitter as draining under auto (NOT under fixed count)
        from lts_fleet.resources import host_boot_id, process_start_id
        my_pid = os.getpid()
        meta_live = {
            "name": "submitter-11",
            "kind": "submitter",
            "pid": my_pid,
            "boot_id": host_boot_id(),
            "proc_start": process_start_id(my_pid),
        }
        rem_24.paths.daemons_dir.mkdir(parents=True, exist_ok=True)
        (rem_24.paths.daemons_dir / "submitter-11.json").write_text(json.dumps(meta_live), encoding="utf-8")
        st_auto = daemon_ctl.daemon_status(rem_24, only="submitter")
        by_auto = {d["name"]: d for d in st_auto["daemons"]}
        self.assertFalse(by_auto["submitter-11"]["configured"])
        self.assertTrue(by_auto["submitter-11"].get("draining"))

        fixed_cfg = FleetConfig(
            {
                **rem_24.data,
                "submission": {**(rem_24.data.get("submission") or {}), "submitters": 1},
            },
            rem_24.config_path,
        )
        st_fixed = daemon_ctl.daemon_status(fixed_cfg, only="submitter")
        by_fixed = {d["name"]: d for d in st_fixed["daemons"]}
        self.assertFalse(by_fixed["submitter-11"]["configured"])
        self.assertFalse(by_fixed["submitter-11"].get("draining", False))

        # 8) Excess run_submitter_daemon does NOT claim handoff/pending and exits 0 cleanly once drained
        import types
        from lts_fleet.submitter import run_submitter_daemon
        es_path.write_text(json.dumps({"count": 6, "base": 6, "ceiling": 24}), encoding="utf-8")
        ex_cfg = FleetConfig(
            {
                **rem_24.data,
                "submission": {**(rem_24.data.get("submission") or {}), "submitters": "auto"},
            },
            rem_24.config_path,
        )
        self.assertNotIn("submitter-11", ex_cfg.submitter_names)
        ex_oma = ex_cfg.paths.submitter_oma("submitter-11")
        (ex_oma / ".oma" / "batch").mkdir(parents=True, exist_ok=True)
        ex_cfg.paths.handoff_pending.mkdir(parents=True, exist_ok=True)
        ex_cfg.paths.handoff_processing.mkdir(parents=True, exist_ok=True)
        ex_cfg.paths.handoff_results.parent.mkdir(parents=True, exist_ok=True)
        pend_f = ex_cfg.paths.handoff_pending / "999_solver-a_mo-keep.json"
        pend_f.write_text(json.dumps({"problem": "mo-keep"}), encoding="utf-8")
        rec_s11 = ex_cfg.paths.daemons_dir / "submitter-11.json"
        rec_s11.write_text(json.dumps({"name": "submitter-11", "kind": "submitter", "pid": my_pid}), encoding="utf-8")
        with mock.patch("lts_fleet.submitter.load_backend", return_value=types.SimpleNamespace(name="stub")):
            rc_s11 = run_submitter_daemon(ex_cfg, sub_name="submitter-11", poll_sec=1)
        self.assertEqual(rc_s11, 0)
        self.assertTrue(pend_f.is_file(), "Excess draining submitter must not claim pending tickets")
        self.assertFalse(rec_s11.exists(), "Drained excess submitter must remove its matching-PID daemon record")

    def test_hard_partial_reduction_gate_and_closure_telemetry(self) -> None:
        import hashlib
        from lts_fleet.discover import refresh_root_queue
        from lts_fleet.overseer import _compute_conversion_telemetry, run_audit
        from lts_fleet.submitter import _process_atomic_multi_bundle, run_atomic_submit

        w_oma = self.cfg.paths.worker_oma("a")
        (w_oma / "reductions").mkdir(parents=True, exist_ok=True)
        (w_oma / "proofs").mkdir(parents=True, exist_ok=True)
        w_fc = self.cfg.paths.worker_fc("a")
        w_fc.mkdir(parents=True, exist_ok=True)
        sub_oma = self.cfg.paths.submitter_oma("submitter")
        sub_fc = self.cfg.paths.submitter_fc("submitter")
        (sub_oma / "reductions").mkdir(parents=True, exist_ok=True)
        (sub_oma / "proofs").mkdir(parents=True, exist_ok=True)
        sub_fc.mkdir(parents=True, exist_ok=True)

        # 1) Closed-reduction gate:
        #    - Unclosed depth-1 reduction (gen.R1 + gen.R1.H1 missing H2) is now REFUSED (exit 2, UNCLOSED_REDUCTION_REFUSED)
        #    - Degenerate 1-hyp re-wrap, trivial True split, and small prefix peel-off are REFUSED (exit 2)
        gen_r1 = "def H1 : Prop := ∀ p : Nat, Nat.Prime p → p ≥ 2\ndef H2 : Prop := ∀ a b : Nat, a + b = b + a\n"
        (w_oma / "reductions" / "gen.R1.lean").write_text(gen_r1, encoding="utf-8")
        (w_oma / "proofs" / "gen.R1.H1.lean").write_text("theorem OMA.solution : ∀ p : Nat, Nat.Prime p → p ≥ 2 := by intro p hp; exact hp.two_le\n", encoding="utf-8")

        peel_r1 = "def H1 : Prop := ∀ n : Nat, n ≤ 300 → n = n\ndef H2 : Prop := ∀ n : Nat, n > 300 → n = n\n"
        (w_oma / "reductions" / "peel.R1.lean").write_text(peel_r1, encoding="utf-8")
        (w_oma / "proofs" / "peel.R1.H1.lean").write_text("theorem OMA.solution : ∀ n : Nat, n ≤ 300 → n = n := fun _ _ => rfl\n", encoding="utf-8")

        wrap_r1 = "def H1 : Prop := ∀ n : Nat, n = n\n"
        (w_oma / "reductions" / "wrap.R1.lean").write_text(wrap_r1, encoding="utf-8")

        part_r1 = "def H1 : Prop := True\ndef H2 : Prop := True\n"
        (w_oma / "reductions" / "part.R1.lean").write_text(part_r1, encoding="utf-8")
        (w_oma / "proofs" / "part.R1.H1.lean").write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        (w_oma / "proofs" / "part.R1.H2.lean").write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")

        stub = _StubBackend(self.cfg)
        err_gen = io.StringIO()
        with mock.patch("lts_fleet.submitter.load_backend", return_value=stub), \
             mock.patch("lts_fleet.submitter._call_run_upstream_lint", return_value=(0, "")), \
             mock.patch("lts_fleet.submitter._check_upstream_conflicts", return_value=[]), \
             contextlib.redirect_stderr(err_gen):
            self.assertEqual(run_atomic_submit(self.cfg, "a", ["gen.R1", "gen.R1.H1"], verify_only=True), 2)
        self.assertIn("UNCLOSED_REDUCTION_REFUSED", err_gen.getvalue())

        for bad_items in (["part.R1", "part.R1.H1"], ["peel.R1", "peel.R1.H1"], ["wrap.R1"]):
            for vo in (True, False):
                err_buf = io.StringIO()
                with mock.patch("lts_fleet.submitter.load_backend", return_value=stub), \
                     mock.patch("lts_fleet.submitter._call_run_upstream_lint", return_value=(0, "")), \
                     mock.patch("lts_fleet.submitter._check_upstream_conflicts", return_value=[]), \
                     contextlib.redirect_stderr(err_buf):
                    rc = run_atomic_submit(self.cfg, "a", bad_items, verify_only=vo)
                self.assertEqual(rc, 2, (bad_items, vo, err_buf.getvalue()))
                self.assertIn("DEGENERATE_REDUCTION_REFUSED", err_buf.getvalue())

        # 2) Same reduction with ALL declared H1 & H2 succeeds (verify_only=True)
        with mock.patch("lts_fleet.submitter.load_backend", return_value=stub), \
             mock.patch("lts_fleet.submitter._call_run_upstream_lint", return_value=(0, "")), \
             mock.patch("lts_fleet.submitter._check_upstream_conflicts", return_value=[]), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(
                run_atomic_submit(self.cfg, "a", ["part.R1", "part.R1.H1", "part.R1.H2"], verify_only=True),
                0,
            )

        # 3) Recursive closure: H2 closed by child R1 that closes its own H1 & H2
        (w_oma / "reductions" / "rec.R1.lean").write_text("def H1 : Prop := True\ndef H2 : Prop := True\n", encoding="utf-8")
        (w_oma / "proofs" / "rec.R1.H1.lean").write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        (w_oma / "reductions" / "rec.R1.H2.R1.lean").write_text("def H1 : Prop := True\ndef H2 : Prop := True\n", encoding="utf-8")
        (w_oma / "proofs" / "rec.R1.H2.R1.H1.lean").write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        (w_oma / "proofs" / "rec.R1.H2.R1.H2.lean").write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")

        with mock.patch("lts_fleet.submitter.load_backend", return_value=stub), \
             mock.patch("lts_fleet.submitter._call_run_upstream_lint", return_value=(0, "")), \
             mock.patch("lts_fleet.submitter._check_upstream_conflicts", return_value=[]), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(
                run_atomic_submit(
                    self.cfg,
                    "a",
                    ["rec.R1", "rec.R1.H1", "rec.R1.H2.R1", "rec.R1.H2.R1.H1", "rec.R1.H2.R1.H2"],
                    verify_only=True,
                ),
                0,
            )
            self.assertEqual(
                run_atomic_submit(
                    self.cfg,
                    "a",
                    ["rec.R1", "rec.R1.H1", "rec.R1.H2.R1", "rec.R1.H2.R1.H1"],
                    verify_only=True,
                ),
                2,
            )

        # 4) Submitter daemon ALSO rejects a pre-queued degenerate (R + H1) bundle
        r_bytes = part_r1.encode("utf-8")
        p_bytes = b"theorem OMA.solution : True := trivial\n"
        tag = "1799200000_1234_abc123_solver-a_part__atomic"
        sr = self.cfg.paths.handoff_pending / f"{tag}_00_part.R1.lean"
        sp = self.cfg.paths.handoff_pending / f"{tag}_01_part.R1.H1.lean"
        sr.write_bytes(r_bytes)
        sp.write_bytes(p_bytes)
        orig_name = f"{tag}.json"
        cj = self.cfg.paths.handoff_processing / orig_name
        meta_obj = {
            "bundle_type": "atomic_multi",
            "problem": "part.R1",
            "root": "part",
            "worker": "solver-a",
            "solver": "a",
            "items": [
                {"problem": "part.R1", "kind": "reduction", "stage_file": sr.name, "sha256": hashlib.sha256(r_bytes).hexdigest(), "bytes": len(r_bytes), "lease": ""},
                {"problem": "part.R1.H1", "kind": "proof", "stage_file": sp.name, "sha256": hashlib.sha256(p_bytes).hexdigest(), "bytes": len(p_bytes), "lease": ""},
            ],
        }
        cj.write_text(json.dumps(meta_obj), encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            res_sub = _process_atomic_multi_bundle(self.cfg, stub, "submitter", sub_oma, sub_fc, cj, orig_name, meta_obj)
        self.assertEqual(res_sub, (False, False))
        f_log = self.cfg.paths.handoff_failed / f"{tag}.log"
        self.assertTrue(f_log.is_file())
        self.assertIn("DEGENERATE_REDUCTION_REFUSED", f_log.read_text(encoding="utf-8"))

        # 5) _compute_conversion_telemetry + run_audit PARTIAL_SPLIT_FARMING flag
        now_ep = time.time()
        evs = []
        for idx in range(6):
            evs.append({"ts_epoch": now_ep - 60 - idx, "worker": "a", "kind": "atomic_handoff", "items": [f"x{idx}.R1", f"x{idx}.R1.H1"]})
            evs.append({"ts_epoch": now_ep - 60 - idx, "worker": "a", "kind": "atomic_submit_ok", "items": [f"x{idx}.R1", f"x{idx}.R1.H1"]})
        evs.append({"ts_epoch": now_ep - 30, "worker": "a", "kind": "handoff", "problem": "DirectRoot"})
        conv = _compute_conversion_telemetry(evs, now_ep, verified_solves=None)
        cb6 = conv["6h"]["closure_breakdown"]
        self.assertEqual(cb6["total_atomic_reduction_bundles"], 6)
        self.assertEqual(cb6["partial_r_h1_bundles"], 6)
        self.assertEqual(cb6["direct_roots"], 1)
        self.assertEqual(cb6["partial_split_ratio"], 1.0)

        self.cfg.paths.events_file.write_text("\n".join(json.dumps(e) for e in evs) + "\n", encoding="utf-8")
        aud = run_audit(self.cfg, read_only=True)
        self.assertTrue(any(f.startswith("PARTIAL_SPLIT_FARMING") for f in aud["fleet_flags"]), aud["fleet_flags"])

        # 6) _build_root_queue includes vetted FormalConjectures kind=="open" entries in fc_open
        cat_p = self.cfg.paths.oma_root / "data" / "catalog.json"
        cat_p.parent.mkdir(parents=True, exist_ok=True)
        cat_p.write_text(
            json.dumps({
                "problems": [
                    {"id": "FC.known_one", "kind": "known", "difficulty": 10},
                    {"id": "FC.open_one", "kind": "open", "difficulty": 20},
                ]
            }),
            encoding="utf-8",
        )
        (self.cfg.paths.oma_root / "statements").mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.oma_root / "statements" / "FC.open_one.lean").write_text(
            "theorem open_one : ∀ n : Nat, n + 0 = n := by sorry\n",
            encoding="utf-8",
        )
        counts_rq = refresh_root_queue(self.cfg, fetch_upstream=False)
        self.assertGreaterEqual(counts_rq.get("fc_open", 0), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
