"""End-to-end stdlib unittest suite for lefttosolve-fleet (zero external deps)."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from lts_fleet.backend import (
    CompileRequest,
    CompileResult,
    ComputeBackend,
    LocalBackend,
    QueueRefreshRequest,
    QueueRefreshResult,
    VerifyRequest,
    VerifyResult,
    load_backend,
)
from lts_fleet.claims import (
    RC_ALREADY_CLAIMED,
    RC_DEEP_SPAM_BLOCKED,
    RC_MAX_CLAIMS,
    RC_OK,
    RC_PARALLEL_SIBLING,
    RC_PAUSED,
    RC_SIBLING_DUPLICATE,
    RC_SKIP_LISTED,
    RC_TIER3_BLOCKED,
    add_fleet_skip,
    claim_problem,
    expand_with_twins,
    release_problem,
)
from lts_fleet.cli import main as cli_main
from lts_fleet.config import FleetConfig
from lts_fleet.events import ack_inbox, post_inbox_message, read_inbox
from lts_fleet.overseer import inspect_lean_artifact, pause_fleet, prune_scratch, resume_fleet, run_audit, run_spot_check
from lts_fleet.resources import CompileSlotGate, HostSnapshot, compute_budget
from lts_fleet.submitter import handoff_proof, normalize_batch_tsv_crlf


class _DummyRemoteBackend:
    """Example custom backend plugin verifying the 3-hook ComputeBackend seam."""

    name = "dummy-remote"

    def __init__(self, cfg: FleetConfig, options: dict | None = None):
        self.cfg = cfg
        self.options = options or {}

    def compile(self, req: CompileRequest) -> CompileResult:
        return CompileResult(0, 0.1, 0.0, "", [], self.name)

    def verify(self, req: VerifyRequest) -> VerifyResult:
        return VerifyResult(0, 0.1, 0.0, "ok", self.name)

    def refresh_queues(self, req: QueueRefreshRequest) -> QueueRefreshResult:
        return QueueRefreshResult({}, {}, 0.1, self.name)


class FleetCoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self._tmp.name)
        self.cfg_path = self.ws / "fleet.config.json"
        self.cfg = FleetConfig(
            {
                "github_handle": "testuser",
                "workspace_dir": str(self.ws),
                "worker_count": 3,
                "worker_names": ["a", "b", "c"],
                "aggressiveness": "balanced",
            },
            self.cfg_path,
        )
        self.cfg.save()
        self.cfg.paths.ensure_runtime_dirs()
        # Create minimal isolated worker dirs
        for w in ("a", "b", "c"):
            (self.cfg.paths.worker_oma(w) / "proofs").mkdir(parents=True, exist_ok=True)
            (self.cfg.paths.worker_oma(w) / "reductions").mkdir(parents=True, exist_ok=True)
            (self.cfg.paths.worker_fc(w)).mkdir(parents=True, exist_ok=True)
            (self.cfg.paths.worker_scratch(w)).mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.submitter_oma("submitter") / "proofs").mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.submitter_oma("submitter") / ".oma" / "batch").mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.submitter_fc("submitter")).mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_aggressiveness_monotonic_sizing(self) -> None:
        host_64 = HostSnapshot("linux", 16, 64.0, 50.0, 14.0, 21.9)
        q = compute_budget("quiet", host=host_64)
        b = compute_budget("balanced", host=host_64)
        m = compute_budget("max", host=host_64)
        self.assertLessEqual(q.max_concurrent_compiles, b.max_concurrent_compiles)
        self.assertLessEqual(b.max_concurrent_compiles, m.max_concurrent_compiles)
        self.assertGreater(q.ram_reserve_gb, b.ram_reserve_gb)
        self.assertGreater(b.ram_reserve_gb, m.ram_reserve_gb)
        self.assertLessEqual(q.lean_memory_mb, b.lean_memory_mb)
        self.assertLessEqual(b.lean_memory_mb, m.lean_memory_mb)
        self.assertLessEqual(m.recommended_workers, 10)

        # Tiny 12 GB laptop must never deadlock (always >= 1 slot)
        host_small = HostSnapshot("linux", 4, 12.0, 4.0, 8.0, 66.7)
        bs = compute_budget("quiet", host=host_small)
        self.assertEqual(bs.max_concurrent_compiles, 1)
        self.assertGreaterEqual(bs.recommended_workers, 1)

    def test_compile_slot_gate_acquire_release_and_dead_reap(self) -> None:
        # Plant a dead PID lock and verify it gets automatically reaped
        dead_slot = self.cfg.paths.slots_dir / "slot_00.lock"
        dead_slot.write_text(json.dumps({"pid": 99999999, "label": "ghost", "ts": time.time() - 5000}), encoding="utf-8")
        budget = compute_budget("balanced", host=HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0))
        gate = CompileSlotGate(self.cfg, budget=budget, label="test")
        wait_s = gate.acquire(timeout_sec=5, poll_sec=0.05, quiet=True)
        self.assertLess(wait_s, 2.0)
        self.assertEqual(len(gate.active_slots()), 1)
        gate.release()
        self.assertEqual(len(gate.active_slots()), 0)

    def test_atomic_claims_guardrails(self) -> None:
        # 1. Clean claim succeeds
        r1 = claim_problem(self.cfg, "a", "mo-12345.R1.H1", skip_remote_check=True)
        self.assertTrue(r1.ok)
        self.assertEqual(r1.exit_code, RC_OK)

        # 2. Sibling claiming same target is blocked
        r_dup = claim_problem(self.cfg, "b", "mo-12345.R1.H1", skip_remote_check=True)
        self.assertFalse(r_dup.ok)
        self.assertEqual(r_dup.exit_code, RC_ALREADY_CLAIMED)

        # 3. Same worker claiming 2nd target without overlap is blocked
        r_max = claim_problem(self.cfg, "a", "mo-99999.R1.H1", skip_remote_check=True)
        self.assertFalse(r_max.ok)
        self.assertEqual(r_max.exit_code, RC_MAX_CLAIMS)

        # 4. Parallel-reduction self-competition blocked (P.R2.H1 while A holds P.R1.H1)
        r_par = claim_problem(self.cfg, "b", "mo-12345.R2.H1", skip_remote_check=True)
        self.assertFalse(r_par.ok)
        self.assertEqual(r_par.exit_code, RC_PARALLEL_SIBLING)

        # 5. Depth >= 4 deep spam blocked
        r_deep = claim_problem(self.cfg, "b", "foo.R1.H1.R1.H1.R1.H1.R1.H1", skip_remote_check=True)
        self.assertFalse(r_deep.ok)
        self.assertEqual(r_deep.exit_code, RC_DEEP_SPAM_BLOCKED)

        # 6. Famous Tier-3 conjecture blocked
        r_t3 = claim_problem(self.cfg, "b", "Collatz.conjecture.R1.H1", skip_remote_check=True)
        self.assertFalse(r_t3.ok)
        self.assertEqual(r_t3.exit_code, RC_TIER3_BLOCKED)

        # 7. Release with reason populates skip_targets and blocks sibling
        release_problem(self.cfg, "a", "mo-12345.R1.H1", reason="open conjecture core")
        r_skip = claim_problem(self.cfg, "b", "mo-12345.R1.H1", skip_remote_check=True)
        self.assertFalse(r_skip.ok)
        self.assertEqual(r_skip.exit_code, RC_SKIP_LISTED)

        # 8. Bare reported_solved_elsewhere must NOT pollute skip_targets
        added = add_fleet_skip(self.cfg, "mo-77777", "b", "reported_solved_elsewhere")
        self.assertFalse(added)

        # 9. Pause flag blocks all claims
        pause_fleet(self.cfg, reason="unit_test_pause")
        r_pause = claim_problem(self.cfg, "b", "mo-77777.R1.H1", skip_remote_check=True)
        self.assertFalse(r_pause.ok)
        self.assertEqual(r_pause.exit_code, RC_PAUSED)
        resume_fleet(self.cfg)

    def test_twins_expansion(self) -> None:
        (self.cfg.paths.oma_root / "data").mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.oma_root / "data" / "twins.json").write_text(
            json.dumps({"pairs": [["mo-100", "arxiv-200"]]}), encoding="utf-8"
        )
        expanded = expand_with_twins(["mo-100"], self.cfg.paths.oma_root)
        self.assertIn("arxiv-200", expanded)

    def test_handoff_and_sibling_dedup_and_crlf_fix(self) -> None:
        proof = self.cfg.paths.worker_oma("a") / "proofs" / "mo-55555.R1.H1.lean"
        proof.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        claim_problem(self.cfg, "a", "mo-55555.R1.H1", skip_remote_check=True)

        rc = handoff_proof(self.cfg, "a", "mo-55555.R1.H1")
        self.assertEqual(rc, 0)
        self.assertEqual(len(list(self.cfg.paths.handoff_pending.glob("*.json"))), 1)

        # Sibling trying to claim or hand off the same proof is blocked
        r_sib = claim_problem(self.cfg, "b", "mo-55555.R1.H1", skip_remote_check=True)
        self.assertEqual(r_sib.exit_code, RC_SIBLING_DUPLICATE)
        proof_b = self.cfg.paths.worker_oma("b") / "proofs" / "mo-55555.R1.H1.lean"
        proof_b.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        rc_dup = handoff_proof(self.cfg, "b", "mo-55555.R1.H1")
        self.assertEqual(rc_dup, 3)

        # CRLF normalization on sending.tsv / queue.tsv
        bdir = self.cfg.paths.submitter_oma("submitter") / ".oma" / "batch"
        sending = bdir / "sending.tsv"
        sending.write_bytes(b"proofs/a.lean\tabc\r\nproofs/b.lean\tdef\r\n")
        fixed = normalize_batch_tsv_crlf(bdir)
        self.assertEqual(fixed, ["sending.tsv"])
        self.assertNotIn(b"\r", sending.read_bytes())

    def test_overseer_spot_check_inbox_audit_and_prune(self) -> None:
        # Clean proof vs dirty proof (>512 KiB, native_decide, illegal set_option, custom axiom)
        clean_p = self.cfg.paths.worker_oma("a") / "proofs" / "clean.lean"
        clean_p.write_text("set_option maxHeartbeats 400000 in\ntheorem OMA.solution : True := trivial\n", encoding="utf-8")
        info_clean = inspect_lean_artifact(clean_p)
        self.assertEqual(info_clean["issues"], [])
        self.assertEqual(info_clean["legal_set_option"], 1)

        dirty_p = self.cfg.paths.worker_oma("b") / "proofs" / "dirty.lean"
        dirty_p.write_text(
            "set_option linter.unusedVariables false\naxiom cheat : False\ntheorem OMA.solution : True := by native_decide\n"
            + ("-- pad\n" * 80000),
            encoding="utf-8",
        )
        info_dirty = inspect_lean_artifact(dirty_p)
        joined = " ".join(info_dirty["issues"])
        self.assertIn("OVER_512K", joined)
        self.assertIn("CUSTOM_AXIOM", joined)
        self.assertIn("NATIVE_DECIDE", joined)
        self.assertIn("ILLEGAL_SET_OPTION", joined)

        spot = run_spot_check(self.cfg, recent_minutes=60)
        self.assertEqual(spot["checked_files"], 2)
        self.assertEqual(spot["flagged_files"], 1)

        # Inbox messaging round-trip
        post_inbox_message(self.cfg, "b", "Drop dirty.lean immediately", severity="urgent")
        unread = read_inbox(self.cfg, "b", unread_only=True)
        self.assertEqual(len(unread), 1)
        self.assertEqual(ack_inbox(self.cfg, "b"), 1)
        self.assertEqual(len(read_inbox(self.cfg, "b", unread_only=True)), 0)

        # Audit runs cleanly without crashing
        rep = run_audit(self.cfg, window_minutes=20)
        self.assertEqual(len(rep["workers"]), 3)
        self.assertIsNone(rep["paused"])

        # Prune scratch deletes strictly old files and preserves recent ones
        old_f = self.cfg.paths.worker_scratch("a") / "old.lean"
        new_f = self.cfg.paths.worker_scratch("a") / "new.lean"
        old_f.write_text("x", encoding="utf-8")
        new_f.write_text("y", encoding="utf-8")
        old_ts = time.time() - 48 * 3600
        os.utime(old_f, (old_ts, old_ts))
        pruned = prune_scratch(self.cfg, older_than_hours=24.0)
        self.assertEqual(pruned["files"], 1)
        self.assertFalse(old_f.exists())
        self.assertTrue(new_f.exists())

    def test_backend_plugin_seam(self) -> None:
        b_local = load_backend(self.cfg)
        self.assertIsInstance(b_local, LocalBackend)
        self.assertIsInstance(b_local, ComputeBackend)

        self.cfg.data["backend"] = {"provider": "tests.test_fleet:_DummyRemoteBackend", "options": {"x": 1}}
        b_custom = load_backend(self.cfg)
        self.assertEqual(b_custom.name, "dummy-remote")
        self.assertEqual(b_custom.options, {"x": 1})

    def test_cli_smoke_commands(self) -> None:
        self.assertEqual(cli_main(["--config", str(self.cfg_path), "resources", "--compare"]), 0)
        self.assertEqual(cli_main(["--config", str(self.cfg_path), "status"]), 0)
        self.assertEqual(cli_main(["--config", str(self.cfg_path), "overseer", "spot-check"]), 0)

    def test_no_private_secrets_or_personal_paths_in_repo(self) -> None:
        """Regression guard ensuring zero credentials, private keys, or hardcoded user paths exist in repo."""
        forbidden = re.compile(
            r"BEGIN (?:OPENSSH|RSA|EC) PRIVATE KEY|"
            r"gh[opsu]_[A-Za-z0-9]{20,}|"
            r"AKIA[0-9A-Z]{16}|"
            r"C:\\Users\\[A-Za-z0-9._-]+|"
            r"/Users/[A-Za-z0-9._-]+|"
            r"/home/[A-Za-z0-9._-]+",
        )
        leaks: list[str] = []
        for fp in REPO_ROOT.rglob("*"):
            if not fp.is_file() or ".git" in fp.parts or "__pycache__" in fp.parts:
                continue
            if fp.resolve() == Path(__file__).resolve():
                continue  # skip this test's own regex literal
            txt = fp.read_text(encoding="utf-8", errors="replace")
            m = forbidden.search(txt)
            if m:
                leaks.append(f"{fp.relative_to(REPO_ROOT)}: matched '{m.group(0)}'")
        self.assertEqual(leaks, [], f"Leaked secrets or personal paths found: {leaks}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
