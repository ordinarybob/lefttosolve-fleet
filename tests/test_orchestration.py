"""Comprehensive offline orchestration & 16-CLI-subcommand test suite (D1.15)."""
from __future__ import annotations

import contextlib
import io
import json
import os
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

from lts_fleet.backend import (
    CompileRequest,
    CompileResult,
    QueueRefreshRequest,
    QueueRefreshResult,
    VerifyRequest,
    VerifyResult,
)
from lts_fleet.claims import claim_problem, find_fleet_skip, find_raced_cache, list_active_locks
from lts_fleet.cli import main as cli_main
from lts_fleet.config import FleetConfig, is_valid_github_handle, normalize_worker_id
from lts_fleet.discover import (
    _count_hypotheses_in_file,
    _load_settled_known_ids,
    next_targets,
    refresh_root_queue,
    refresh_tree_queue,
)
from lts_fleet.events import post_inbox_message, read_inbox
from lts_fleet.http_util import (
    download_file,
    http_get_text,
    query_desk_taken,
    query_pending_earliest_status,
    release_desk_lease,
)
from lts_fleet.lean_ops import compile_lean_file, prerequisite_chain, stage_target
from lts_fleet.overseer import pause_fleet, resume_fleet, run_race_check
from lts_fleet.resources import HostSnapshot
from lts_fleet.setup_init import run_doctor, run_init
from lts_fleet.submitter import handoff_proof, run_atomic_submit, run_submitter_daemon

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
            rc, out, _ = _run_cli(["prompts", "--json"])
            self.assertEqual(rc, 0)
            pr_info = json.loads(out)
            self.assertEqual(len(pr_info["solvers"]), 2)
            self.assertTrue((self.ws / "prompts" / "ready" / "solver-a.md").is_file())
            self.assertNotIn("<WORKER_ID>", (self.ws / "prompts" / "ready" / "solver-a.md").read_text(encoding="utf-8"))

    def test_prompts_rendering_and_up_down_daemon_lifecycle(self) -> None:
        from lts_fleet.daemon_ctl import down_daemons
        from lts_fleet.resources import pid_is_alive

        def _run_cli(args: list[str]) -> tuple[int, str, str]:
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = cli_main(["--config", str(self.cfg_path), *args])
            return rc, out.getvalue(), err.getvalue()

        # 1. prompts renders one file per worker and prunes stale worker prompts when worker_count shrinks
        rc, out, _ = _run_cli(["prompts", "--json"])
        self.assertEqual(rc, 0)
        self.assertTrue((self.ws / "prompts" / "ready" / "solver-c.md").is_file())
        self.assertTrue((self.ws / "prompts" / "ready" / "overseer.md").is_file())
        self.assertTrue((self.ws / "prompts" / "ready" / "HOW_TO_USE.txt").is_file())
        txt_b = (self.ws / "prompts" / "ready" / "solver-b.md").read_text(encoding="utf-8")
        self.assertIn("Solver `b`", txt_b)
        self.assertNotIn("<WORKER_ID>", txt_b)

        rc, _, _ = _run_cli(["init", "--handle", "testuser", "--workers", "2", "--submitters", "1", "--non-interactive", "--skip-clone"])
        self.assertEqual(rc, 0)
        self.assertTrue((self.ws / "prompts" / "ready" / "solver-a.md").is_file())
        self.assertTrue((self.ws / "prompts" / "ready" / "solver-b.md").is_file())
        self.assertFalse((self.ws / "prompts" / "ready" / "solver-c.md").exists())

        # 2. up --detach spawns managed daemons, stays idempotent on second call, and down terminates exact PIDs
        self.addCleanup(lambda: down_daemons(self.cfg))
        sleep_cmd = [sys.executable, "-c", "import time; time.sleep(60)"]
        fake_roles = [("refresher", sleep_cmd), ("submitter", sleep_cmd)]

        with mock.patch("lts_fleet.daemon_ctl.managed_roles", return_value=fake_roles):
            rc1, out1, _ = _run_cli(["up", "--detach", "--json"])
            self.assertEqual(rc1, 0)
            data1 = json.loads(out1)
            by_role1 = {d["role"]: d for d in data1["daemons"]}
            self.assertEqual(by_role1["refresher"]["status"], "started")
            self.assertEqual(by_role1["submitter"]["status"], "started")
            pid_ref = by_role1["refresher"]["pid"]
            pid_sub = by_role1["submitter"]["pid"]
            self.assertTrue(pid_is_alive(pid_ref))
            self.assertTrue(pid_is_alive(pid_sub))
            self.assertTrue((self.cfg.paths.daemons_dir / "refresher.json").is_file())
            self.assertTrue((self.cfg.paths.daemons_dir / "submitter.json").is_file())

            # Second up --detach is idempotent (no duplicate spawns)
            rc2, out2, _ = _run_cli(["up", "--detach", "--json"])
            self.assertEqual(rc2, 0)
            by_role2 = {d["role"]: d for d in json.loads(out2)["daemons"]}
            self.assertEqual(by_role2["refresher"]["status"], "already_running")
            self.assertEqual(by_role2["refresher"]["pid"], pid_ref)
            self.assertEqual(by_role2["submitter"]["status"], "already_running")
            self.assertEqual(by_role2["submitter"]["pid"], pid_sub)

        # down cleanly terminates only the verified PIDs and removes PID files
        rc3, out3, _ = _run_cli(["down", "--json"])
        self.assertEqual(rc3, 0)
        res3 = json.loads(out3)
        self.assertEqual({x["role"] for x in res3["stopped"]}, {"refresher", "submitter"})
        self.assertEqual(res3["failed"], [])
        self.assertFalse(pid_is_alive(pid_ref))
        self.assertFalse(pid_is_alive(pid_sub))
        self.assertFalse((self.cfg.paths.daemons_dir / "refresher.json").exists())
        self.assertFalse((self.cfg.paths.daemons_dir / "submitter.json").exists())

        # Second down is a clean no-op
        rc4, out4, _ = _run_cli(["down", "--json"])
        self.assertEqual(rc4, 0)
        self.assertEqual(json.loads(out4)["stopped"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
