"""Hardened core & security stdlib unittest suite for lefttosolve-fleet (100% offline)."""
from __future__ import annotations

import contextlib
import io
import json
import os
import re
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
    add_raced_cache,
    all_parent_branches,
    ancestor_ids,
    claim_problem,
    compact_raced_cache,
    expand_with_twins,
    find_fleet_skip,
    find_raced_cache,
    heartbeat_worker_locks,
    lease_target_id,
    lineage_ids,
    list_active_locks,
    parse_batch_tsv_entries,
    prune_stale,
    release_problem,
    renew_problem,
)
from lts_fleet.cli import main as cli_main
from lts_fleet.config import FleetConfig, normalize_worker_id
from lts_fleet.events import (
    ack_inbox,
    append_jsonl,
    log_event,
    post_inbox_message,
    read_events,
    read_inbox,
    surface_unread_notices,
)
from lts_fleet.overseer import (
    inspect_lean_artifact,
    pause_fleet,
    prune_scratch,
    resume_fleet,
    run_audit,
    run_spot_check,
)
from lts_fleet.resources import (
    AGGRESSIVENESS_PROFILES,
    CompileSlotGate,
    HostSnapshot,
    _probe_cgroup_memory_kb,
    _probe_memory_macos,
    _probe_memory_windows,
    compute_budget,
    run_managed_subprocess,
    subprocess_priority_kwargs,
)
from lts_fleet.submitter import handoff_proof, normalize_batch_tsv_crlf

_ENV_KEYS_TO_ISOLATE = (
    "OMA_GITHUB_HANDLE",
    "LTS_AGGRESSIVENESS",
    "LTS_FLEET_CONFIG",
    "OMA_SUBMIT",
    "OMA_SUBMIT_KEY",
    "ELAN_HOME",
)


class _DummyRemoteBackend:
    """Example custom backend plugin verifying the v1 ComputeBackend seam."""

    name = "dummy-remote"

    def __init__(self, cfg: FleetConfig, options: dict | None = None):
        self.cfg = cfg
        self.options = options or {}
        self.compile_calls: list[CompileRequest] = []
        self.refresh_calls: list[QueueRefreshRequest] = []

    def compile(self, req: CompileRequest) -> CompileResult:
        self.compile_calls.append(req)
        if req.olean_out is not None:
            req.olean_out.parent.mkdir(parents=True, exist_ok=True)
            req.olean_out.write_bytes(b"FAKE_OLEAN")
        return CompileResult(0, 0.05, 0.0, "", [], self.name)

    def verify(self, req: VerifyRequest) -> VerifyResult:
        return VerifyResult(0, 0.05, 0.0, "ok", self.name)

    def refresh_queues(self, req: QueueRefreshRequest) -> QueueRefreshResult:
        self.refresh_calls.append(req)
        return QueueRefreshResult({}, {}, 0.05, self.name)

    def health_check(self) -> tuple[bool, str]:
        return True, "dummy healthy"

    def resource_status(self) -> dict[str, int]:
        return {"compile_slots_active": 1, "compile_slots_max": 7}


class FleetCoreTests(unittest.TestCase):
    def setUp(self) -> None:
        # D1.23: isolate host env vars cleanly so active fleet shells never contaminate tests
        clean_env = {k: v for k, v in os.environ.items() if k not in _ENV_KEYS_TO_ISOLATE}
        env_patch = mock.patch.dict(os.environ, clean_env, clear=True)
        env_patch.start()
        self.addCleanup(env_patch.stop)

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
        (self.cfg.paths.submitter_oma("submitter") / "proofs").mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.submitter_oma("submitter") / ".oma" / "batch").mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.submitter_fc("submitter")).mkdir(parents=True, exist_ok=True)

    # ---------- Resources, sizing, probes, process trees, slot gate ----------

    def test_aggressiveness_monotonic_sizing_and_overrides(self) -> None:
        # B1.23: no dead scalar lean_threads key; declarative lean_threads_rules present
        for prof in AGGRESSIVENESS_PROFILES.values():
            self.assertNotIn("lean_threads", prof)
            self.assertIn("lean_threads_rules", prof)

        host_64 = HostSnapshot("linux", 24, 64.0, 50.0, 14.0, 21.9)
        q = compute_budget("quiet", host=host_64)
        b = compute_budget("balanced", host=host_64)
        m = compute_budget("max", host=host_64)
        self.assertLess(q.max_concurrent_compiles, b.max_concurrent_compiles)
        self.assertLess(b.max_concurrent_compiles, m.max_concurrent_compiles)
        self.assertEqual((q.lean_threads, b.lean_threads, m.lean_threads), (1, 2, 3))
        self.assertEqual((q.lean_memory_mb, b.lean_memory_mb, m.lean_memory_mb), (6144, 8192, 10240))
        self.assertGreater(q.ram_reserve_gb, b.ram_reserve_gb)
        self.assertGreater(b.ram_reserve_gb, m.ram_reserve_gb)
        self.assertLessEqual(m.recommended_workers, 10)
        # 16 CPUs / 64 GB: balanced uses -j 2, max uses -j 3
        host_16 = HostSnapshot("linux", 16, 64.0, 50.0, 14.0, 21.9)
        self.assertEqual(compute_budget("balanced", host=host_16).lean_threads, 2)
        self.assertEqual(compute_budget("max", host=host_16).lean_threads, 3)

        # CPU threshold checks (4 / 8 / 16 CPUs)
        self.assertEqual(compute_budget("balanced", host=HostSnapshot("linux", 4, 32.0, 24.0, 8.0, 25.0)).lean_threads, 1)
        self.assertEqual(compute_budget("balanced", host=HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0)).lean_threads, 2)
        self.assertEqual(compute_budget("max", host=HostSnapshot("linux", 4, 32.0, 24.0, 8.0, 25.0)).lean_threads, 1)
        self.assertEqual(compute_budget("max", host=HostSnapshot("linux", 6, 32.0, 24.0, 8.0, 25.0)).lean_threads, 2)

        # <14 GB laptop cap: recommended_workers <= 2 and >= 1 slot
        host_small = HostSnapshot("linux", 4, 12.0, 4.0, 8.0, 66.7)
        bs_q = compute_budget("quiet", host=host_small)
        bs_m = compute_budget("max", host=host_small)
        self.assertEqual(bs_q.max_concurrent_compiles, 1)
        self.assertLessEqual(bs_m.recommended_workers, 2)
        self.assertGreaterEqual(bs_q.recommended_workers, 1)

        # Explicit overrides
        ov = compute_budget(
            "balanced",
            host=host_64,
            overrides={"max_concurrent_compiles": 3, "lean_threads": 4, "lean_memory_mb": 4096, "ram_reserve_gb": 9.5},
        )
        self.assertEqual(ov.max_concurrent_compiles, 3)
        self.assertEqual(ov.lean_threads, 4)
        self.assertEqual(ov.lean_memory_mb, 4096)
        self.assertEqual(ov.ram_reserve_gb, 9.5)

    def test_memory_probes_priority_and_process_tree_timeout(self) -> None:
        # B1.24 macOS: non-overlapping pages (purgeable NOT added on top of inactive) + 16 KiB page size
        fake_vm = (
            "Mach Virtual Memory Statistics: (page size of 16384 bytes)\n"
            "Pages free:                             10000.\n"
            "Pages active:                           20000.\n"
            "Pages inactive:                         30000.\n"
            "Pages speculative:                      5000.\n"
            "Pages purgeable:                        25000.\n"
        )
        with mock.patch("lts_fleet.resources.subprocess.check_output") as m_co:
            m_co.side_effect = [str(16 * 1024**3) + "\n", fake_vm]
            total_gb, avail_gb = _probe_memory_macos()
        self.assertAlmostEqual(total_gb, 16.0, places=2)
        expected_avail = (10000 + 30000 + 5000) * 16384 / (1024**3)
        self.assertAlmostEqual(avail_gb, expected_avail, places=2)

        # B1.16 nested cgroup v2 with inactive_file subtraction & host clamp
        cg_root = self.ws / "fake_cg"
        cg_leaf = cg_root / "slice"
        cg_leaf.mkdir(parents=True)
        (cg_leaf / "memory.max").write_text(str(8 * 1024**3), encoding="utf-8")
        (cg_leaf / "memory.current").write_text(str(5 * 1024**3), encoding="utf-8")
        (cg_leaf / "memory.stat").write_text(f"inactive_file {2 * 1024**3}\n", encoding="utf-8")
        with mock.patch("lts_fleet.resources._cgroup_v2_dirs", return_value=[cg_leaf]):
            t_kb, a_kb = _probe_cgroup_memory_kb(64 * 1024 * 1024, 50 * 1024 * 1024)
        self.assertEqual(t_kb, 8 * 1024 * 1024)
        self.assertEqual(a_kb, 5 * 1024 * 1024)  # 8 - (5 - 2) = 5 GiB

        # B1.27: POSIX never emits preexec_fn; Windows max inherits priority (0)
        b_bal = compute_budget("balanced", host=HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0))
        b_max = compute_budget("max", host=HostSnapshot("win32", 8, 32.0, 24.0, 8.0, 25.0))
        with mock.patch("lts_fleet.resources.sys.platform", "linux"):
            self.assertNotIn("preexec_fn", subprocess_priority_kwargs(b_bal))
        with mock.patch("lts_fleet.resources.sys.platform", "win32"):
            self.assertEqual(subprocess_priority_kwargs(b_max), {})

        # B1.2: run_managed_subprocess kills grandchild tree promptly on timeout without hanging
        script = (
            "import subprocess, sys, time; "
            "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(10)']); "
            "print('started', flush=True); time.sleep(10)"
        )
        t0 = time.monotonic()
        res = run_managed_subprocess([sys.executable, "-c", script], timeout=0.6)
        elapsed = time.monotonic() - t0
        self.assertTrue(res.timed_out)
        self.assertEqual(res.returncode, 124)
        self.assertLess(elapsed, 4.0)

    def test_compile_slot_gate_dead_reap_ram_admission_and_tickets(self) -> None:
        # Separate fresh-timestamp dead-PID reap from 3600s age reap (D1.14)
        dead_fresh = self.cfg.paths.slots_dir / "slot_00.lock"
        dead_fresh.write_text(
            json.dumps({"pid": 99999999, "label": "fresh-dead", "ts": time.time(), "token": "t0"}),
            encoding="utf-8",
        )
        # Also plant a stale boot-id / old wait ticket (X1.1)
        stale_ticket = self.cfg.paths.slots_dir / "wait_1000000000000_1_dead.ticket"
        stale_ticket.write_text(
            json.dumps({"pid": os.getpid(), "boot_id": "different-boot-id", "ts": time.time() - 5000}),
            encoding="utf-8",
        )
        old_t = time.time() - 5000
        os.utime(stale_ticket, (old_t, old_t))

        high_ram = HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0)
        low_ram = HostSnapshot("linux", 8, 32.0, 3.0, 29.0, 90.6)
        budget = compute_budget("balanced", host=high_ram, overrides={"max_concurrent_compiles": 2})

        g1 = CompileSlotGate(self.cfg, budget=budget, label="w1", probe_fn=lambda: high_ram)
        wait_s = g1.acquire(timeout_sec=3, poll_sec=0.05, quiet=True)
        self.assertLess(wait_s, 1.5)
        self.assertFalse(stale_ticket.exists())
        self.assertEqual(len(g1.active_slots()), 1)

        # Cold-start ramp & low RAM must block slot 2 (B1.10 / B1.11)
        g2_low = CompileSlotGate(self.cfg, budget=budget, label="w2-low", probe_fn=lambda: low_ram)
        with self.assertRaises(TimeoutError):
            g2_low.acquire(timeout_sec=0.25, poll_sec=0.05, quiet=True)

        # High RAM with aged slot 0 (>20s) admits slot 2, and max_concurrent_compiles=2 blocks slot 3
        slot0_path = self.cfg.paths.slots_dir / "slot_00.lock"
        meta0 = json.loads(slot0_path.read_text(encoding="utf-8"))
        meta0["ts"] = time.time() - 30.0
        slot0_path.write_text(json.dumps(meta0), encoding="utf-8")

        g2 = CompileSlotGate(self.cfg, budget=budget, label="w2", probe_fn=lambda: high_ram)
        g2.acquire(timeout_sec=2, poll_sec=0.05, quiet=True)
        self.assertEqual(len(g1.active_slots()), 2)

        g3 = CompileSlotGate(self.cfg, budget=budget, label="w3", probe_fn=lambda: high_ram)
        with self.assertRaises(TimeoutError):
            g3.acquire(timeout_sec=0.25, poll_sec=0.05, quiet=True)

        # Token ownership guard: overwriting slot_00 token prevents stale g1.release() from deleting it (B1.11)
        meta0_stolen = json.loads(slot0_path.read_text(encoding="utf-8"))
        meta0_stolen["token"] = "different-owner-token"
        slot0_path.write_text(json.dumps(meta0_stolen), encoding="utf-8")
        g1.release()
        self.assertTrue(slot0_path.exists())
        slot0_path.unlink(missing_ok=True)
        g2.release()
        self.assertEqual(len(g2.active_slots()), 0)

        # Slot-0 deadlock-free guarantee works under low RAM ONLY when active_slots == 0
        g_low_first = CompileSlotGate(self.cfg, budget=budget, label="first-low", probe_fn=lambda: low_ram)
        g_low_first.acquire(timeout_sec=2, poll_sec=0.05, quiet=True)
        self.assertEqual(g_low_first._slot_path.name, "slot_00.lock")
        g_low_first.release()

    # ---------- Claims, lineage, twins, pause/resume ----------

    def test_atomic_claims_guardrails_lineage_and_pause(self) -> None:
        # C1.19 depth >= 2 reduction ancestors & lease_target_id
        self.assertEqual(ancestor_ids("P.R1.H2.R1"), ["P.R1.H2.R1", "P.R1.H2", "P"])
        self.assertEqual(ancestor_ids("P.R1.H2.R3.H1.R2"), ["P.R1.H2.R3.H1.R2", "P.R1.H2.R3.H1", "P.R1.H2", "P"])
        self.assertEqual(lease_target_id("P.R1"), "P")
        self.assertEqual(lease_target_id("P.R1.H2"), "P.R1.H2")
        self.assertEqual(all_parent_branches("P.R1.H2.R3.H1"), [("P.R1.H2", "R3"), ("P", "R1")])

        # 1. Clean claim + list_active_locks
        r1 = claim_problem(self.cfg, "a", "mo-12345.R1.H1", skip_remote_check=True)
        self.assertTrue(r1.ok)
        self.assertEqual(r1.exit_code, RC_OK)
        self.assertEqual(len(list_active_locks(self.cfg)), 1)

        # 2. Same-branch sibling collaboration ALLOWED (mo-12345.R1.H2)
        r_same_branch = claim_problem(self.cfg, "b", "mo-12345.R1.H2", skip_remote_check=True)
        self.assertTrue(r_same_branch.ok)
        release_problem(self.cfg, "b", "mo-12345.R1.H2")
        self.assertFalse((self.cfg.paths.claims_dir / "mo-12345.R1.H2.lock").exists())

        # 3. Ownership check on renew & release (C1.11 / D1.19)
        self.assertFalse(renew_problem(self.cfg, "b", "mo-12345.R1.H1").ok)
        self.assertFalse(release_problem(self.cfg, "b", "mo-12345.R1.H1").ok)
        self.assertTrue((self.cfg.paths.claims_dir / "mo-12345.R1.H1.lock").exists())
        self.assertTrue(renew_problem(self.cfg, "a", "mo-12345.R1.H1").ok)

        # 4. Sibling duplicate, max claims, parallel branch, deep spam, tier-3
        self.assertEqual(claim_problem(self.cfg, "b", "mo-12345.R1.H1", skip_remote_check=True).exit_code, RC_ALREADY_CLAIMED)
        self.assertEqual(claim_problem(self.cfg, "a", "mo-99999.R1.H1", skip_remote_check=True).exit_code, RC_MAX_CLAIMS)
        self.assertEqual(claim_problem(self.cfg, "b", "mo-12345.R2.H1", skip_remote_check=True).exit_code, RC_PARALLEL_SIBLING)
        self.assertEqual(claim_problem(self.cfg, "b", "foo.R1.H1.R1.H1.R1.H1.R1.H1", skip_remote_check=True).exit_code, RC_DEEP_SPAM_BLOCKED)
        self.assertEqual(claim_problem(self.cfg, "b", "Collatz.conjecture.R1.H1", skip_remote_check=True).exit_code, RC_TIER3_BLOCKED)

        # 5. Release with reason persists skip BEFORE unlink (X1.13) and deletes lock
        with mock.patch("lts_fleet.claims._release_worker_desk_lease", side_effect=RuntimeError("net err")):
            try:
                release_problem(self.cfg, "a", "mo-12345.R1.H1", reason="open conjecture core")
            except RuntimeError:
                pass
        self.assertIsNotNone(find_fleet_skip(self.cfg, "mo-12345.R1.H1.lean"))  # .lean stripped!
        (self.cfg.paths.claims_dir / "mo-12345.R1.H1.lock").unlink(missing_ok=True)
        self.assertEqual(claim_problem(self.cfg, "b", "mo-12345.R1.H1", skip_remote_check=True).exit_code, RC_SKIP_LISTED)

        # 6. Bare reported_solved_elsewhere rejected, combined math reason accepted
        self.assertFalse(add_fleet_skip(self.cfg, "mo-77777", "b", "reported_solved_elsewhere"))
        self.assertIsNone(find_fleet_skip(self.cfg, "mo-77777"))
        self.assertTrue(add_fleet_skip(self.cfg, "mo-77778", "b", "reported_solved_elsewhere; false statement counterexample n=3"))

        # 7. Pause & PROJECT_PAUSED.flag scope + >60m pre-pause lock preservation (D1.18)
        r_pre = claim_problem(self.cfg, "c", "mo-88888.R1.H1", skip_remote_check=True)
        self.assertTrue(r_pre.ok)
        lk_pre = self.cfg.paths.claims_dir / "mo-88888.R1.H1.lock"
        pause_fleet(self.cfg, reason="local_pause", project_wide=False)
        pause_fleet(self.cfg, reason="proj_pause", project_wide=True)
        # Backdate both lock and pause flag by 90 minutes to simulate a 90m pause
        old_90 = time.time() - 90 * 60
        os.utime(lk_pre, (old_90, old_90))
        os.utime(self.cfg.paths.paused_flag, (old_90 + 10, old_90 + 10))
        os.utime(self.cfg.paths.project_paused_flag, (old_90 + 10, old_90 + 10))

        self.assertEqual(claim_problem(self.cfg, "b", "mo-77777.R1.H1", skip_remote_check=True).exit_code, RC_PAUSED)
        # Local resume must NOT clear PROJECT_PAUSED.flag
        rem_local = resume_fleet(self.cfg, project_wide=False)
        self.assertEqual(rem_local, ["PAUSED.flag"])
        self.assertTrue(self.cfg.paths.project_paused_flag.is_file())
        self.assertEqual(claim_problem(self.cfg, "b", "mo-77777.R1.H1", skip_remote_check=True).exit_code, RC_PAUSED)

        # Project-wide resume clears PROJECT_PAUSED.flag and touches pre-pause lock so prune_stale keeps it
        rem_proj = resume_fleet(self.cfg, project_wide=True)
        self.assertIn("PROJECT_PAUSED.flag", rem_proj)
        prune_stale(self.cfg, stale_minutes=60)
        self.assertTrue(lk_pre.exists())
        release_problem(self.cfg, "c", "mo-88888.R1.H1")

        # 8. 0-byte orphan lock >15s reaped by prune_stale (X1.13), and raced_cache dedup/compaction (C1.30)
        zlock = self.cfg.paths.claims_dir / "orphan-zero.lock"
        zlock.write_bytes(b"")
        os.utime(zlock, (time.time() - 30, time.time() - 30))
        pl, _ = prune_stale(self.cfg, stale_minutes=60)
        self.assertGreaterEqual(pl, 1)
        self.assertFalse(zlock.exists())

        for _ in range(5):
            add_raced_cache(self.cfg, "mo-raced-1", "external PR #1", permanent=False)
        append_jsonl(
            self.cfg.paths.raced_cache_file,
            {"problem": "mo-expired", "reason": "old", "ts_epoch": int(time.time() - 7000), "permanent": False},
        )
        kept = compact_raced_cache(self.cfg, ttl_sec=5400)
        self.assertEqual(kept, 1)
        self.assertIsNotNone(find_raced_cache(self.cfg, "mo-raced-1"))
        self.assertIsNone(find_raced_cache(self.cfg, "mo-expired"))

    def test_twins_expansion_and_claim_integration(self) -> None:
        (self.cfg.paths.oma_root / "data").mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.oma_root / "data" / "twins.json").write_text(
            json.dumps({"pairs": [["mo-100", "arxiv-200"]]}), encoding="utf-8"
        )
        # Bidirectional & input preservation
        fwd = expand_with_twins(["mo-100"], self.cfg.paths.oma_root)
        rev = expand_with_twins(["arxiv-200"], self.cfg.paths.oma_root)
        self.assertIn("mo-100", fwd)
        self.assertIn("arxiv-200", fwd)
        self.assertIn("mo-100", rev)
        self.assertIn("arxiv-200", rev)

        # Ancestor-linked lineage & claim integration
        lin = lineage_ids(self.cfg, "mo-100.R1.H1")
        self.assertIn("arxiv-200", lin)
        self.assertTrue(claim_problem(self.cfg, "a", "arxiv-200", skip_remote_check=True).ok)
        r_twin_block = claim_problem(self.cfg, "b", "mo-100.R1.H1", skip_remote_check=True)
        self.assertFalse(r_twin_block.ok)
        self.assertEqual(r_twin_block.exit_code, RC_ALREADY_CLAIMED)
        release_problem(self.cfg, "a", "arxiv-200")

        # Permanent raced cache on root twin hits child leaf
        add_raced_cache(self.cfg, "arxiv-200", "merged", permanent=True)
        self.assertIsNotNone(find_raced_cache(self.cfg, "mo-100.R1.H1"))

    def test_handoff_lint_dedup_lease_safety_and_tsv_parsing(self) -> None:
        # Install stub tools/lint.py + data/catalog.json that fails when 'FORBIDDEN_MARKER' is present
        tools_dir = self.cfg.paths.worker_oma("a") / "tools"
        tools_dir.mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.worker_oma("a") / "data").mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.worker_oma("a") / "data" / "catalog.json").write_text('{"problems":[]}', encoding="utf-8")
        (tools_dir / "lint.py").write_text(
            "import pathlib, sys\n"
            "p = pathlib.Path(sys.argv[1])\n"
            "txt = p.read_text(encoding='utf-8')\n"
            "if 'FORBIDDEN_MARKER' in txt:\n"
            "    print('lint: forbidden marker')\n"
            "    sys.exit(1)\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        bad_proof = self.cfg.paths.worker_oma("a") / "proofs" / "mo-55555.R1.H1.lean"
        bad_proof.write_text("-- FORBIDDEN_MARKER\ntheorem OMA.solution : True := trivial\n", encoding="utf-8")
        claim_problem(self.cfg, "a", "mo-55555.R1.H1", skip_remote_check=True)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(handoff_proof(self.cfg, "a", "mo-55555.R1.H1"), 1)

        # Valid proof with lease preserved if atomic replace fails (X1.12)
        bad_proof.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        ldir = self.cfg.paths.worker_oma("a") / ".oma" / "leases"
        ldir.mkdir(parents=True, exist_ok=True)
        lease_f = ldir / "mo-55555.R1.H1"
        lease_f.write_text("lease-uuid-123\n", encoding="utf-8")

        with mock.patch("lts_fleet.submitter.atomic_write_text", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                handoff_proof(self.cfg, "a", "mo-55555.R1.H1")
        self.assertTrue(lease_f.is_file())  # Lease NOT destroyed on failed handoff!

        # Successful handoff with allow_shorter=True
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc = handoff_proof(self.cfg, "a", "mo-55555.R1.H1", allow_shorter=True)
        self.assertEqual(rc, 0)
        self.assertFalse(lease_f.exists())
        self.assertFalse((self.cfg.paths.claims_dir / "mo-55555.R1.H1.lock").exists())

        jsons = list(self.cfg.paths.handoff_pending.glob("*.json"))
        self.assertEqual(len(jsons), 1)
        meta = json.loads(jsons[0].read_text(encoding="utf-8"))
        self.assertTrue(meta["allow_shorter"])
        self.assertEqual(meta["lease"], "lease-uuid-123")
        self.assertFalse(Path(meta["proof_stage"]).is_absolute())
        self.assertTrue((self.cfg.paths.handoff_pending / meta["proof_stage"]).is_file())

        # Sibling blocked by handoff/pending
        self.assertEqual(claim_problem(self.cfg, "b", "mo-55555.R1.H1", skip_remote_check=True).exit_code, RC_SIBLING_DUPLICATE)
        (self.cfg.paths.worker_oma("b") / "proofs" / "mo-55555.R1.H1.lean").write_text(
            "theorem OMA.solution : True := trivial\n", encoding="utf-8"
        )
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(handoff_proof(self.cfg, "b", "mo-55555.R1.H1"), 3)

        # CRLF normalization on BOTH sending.tsv AND queue.tsv (exact LF output!)
        bdir = self.cfg.paths.submitter_oma("submitter") / ".oma" / "batch"
        sending = bdir / "sending.tsv"
        queue = bdir / "queue.tsv"
        sending.write_bytes(b"proofs/a.lean\tabc\r\nproofs/b.lean\tdef\r\n")
        queue.write_bytes(b"proofs/c.lean\tghi\r\n")
        fixed = normalize_batch_tsv_crlf(bdir)
        self.assertEqual(sorted(fixed), ["queue.tsv", "sending.tsv"])
        self.assertEqual(sending.read_bytes(), b"proofs/a.lean\tabc\nproofs/b.lean\tdef\n")
        self.assertEqual(queue.read_bytes(), b"proofs/c.lean\tghi\n")

        # site.tsv explicit tab-column parsing (rejected rows excluded!) (C1.9)
        site_tsv = bdir / "site.tsv"
        site_tsv.write_text(
            "2026-12-26T00:00:00Z\tsub\tproofs/ok.lean\treceipt 42\n"
            "2026-12-26T00:01:00Z\tsub\tproofs/dup.lean\tidentical_to_a_queued_receipt\n",
            encoding="utf-8",
        )
        acc, rej = parse_batch_tsv_entries(site_tsv, is_site_tsv=True)
        self.assertEqual(acc, ["proofs/ok.lean"])
        self.assertEqual(rej, 1)

    # ---------- Overseer spot-check, audit, inbox, nudge hook, prune ----------

    def test_overseer_spot_check_comments_rules_and_priority(self) -> None:
        # Comment-only sorry/native_decide/set_option must NOT flag; OMA.disproof & theorem main -> has_solution=True
        clean_p = self.cfg.paths.worker_oma("a") / "proofs" / "clean.lean"
        clean_p.write_text(
            "-- sorry native_decide axiom cheat\n"
            "/- nested /- sorry -/ set_option pp.all true -/\n"
            "set_option maxHeartbeats 400000 in\n"
            "theorem OMA.disproof : True := trivial\n",
            encoding="utf-8",
        )
        ic = inspect_lean_artifact(clean_p)
        self.assertEqual(ic["issues"], [])
        self.assertEqual(ic["sorry"], 0)
        self.assertEqual(ic["legal_set_option"], 1)
        self.assertTrue(ic["has_solution"])

        # Individual set_option sub-rule checks + chained inline + private axiom + admit + quote + dynamic OVER_MAX_BYTES
        for bad_snippet in (
            "set_option pp.all 1 in\n",              # disallowed name
            "set_option maxHeartbeats true in\n",    # non-digit val
            "set_option maxHeartbeats 100\n",        # missing `in`
            "set_option maxHeartbeats 100 in set_option pp.all true in\n",  # chained inline
        ):
            fp = self.ws / "so_test.lean"
            fp.write_text(bad_snippet + "theorem main : True := trivial\n", encoding="utf-8")
            info = inspect_lean_artifact(fp)
            self.assertTrue(any("ILLEGAL_SET_OPTION" in x for x in info["issues"]), bad_snippet)
            self.assertTrue(info["has_solution"])

        dirty_p = self.cfg.paths.worker_oma("b") / "proofs" / "dirty.lean"
        dirty_p.write_text(
            'private axiom cheat : False\n'
            'def s := "nope"\n'
            'theorem OMA.solution : True := by admit\n'
            + ("-- pad\n" * 400),
            encoding="utf-8",
        )
        id_small = inspect_lean_artifact(dirty_p, max_bytes=1000)
        joined = " ".join(id_small["issues"])
        self.assertIn("OVER_MAX_BYTES", joined)
        self.assertIn("CUSTOM_AXIOM", joined)
        self.assertIn("DOUBLE_QUOTE", joined)
        self.assertIn("FORBIDDEN_ADMIT", joined)

        # tools/large_proofs.txt allowlist permits >512 KiB up to 4 MiB
        w_oma = self.cfg.paths.worker_oma("b")
        (w_oma / "tools").mkdir(parents=True, exist_ok=True)
        (w_oma / "tools" / "large_proofs.txt").write_text("proofs/dirty.lean # approved\n", encoding="utf-8")
        id_allow = inspect_lean_artifact(dirty_p, max_bytes=1000, oma_dir=w_oma)
        self.assertFalse(any("OVER_MAX_BYTES" in x for x in id_allow["issues"]))

        # Short (<1200 B) proof with sorry & reduction with sorry MUST be flagged, never hidden behind 15 newer scratch files
        short_sorry = self.cfg.paths.worker_oma("a") / "proofs" / "short.lean"
        short_sorry.write_text("theorem OMA.solution : True := by sorry\n", encoding="utf-8")
        red_sorry = self.cfg.paths.worker_oma("a") / "reductions" / "foo.R1.lean"
        red_sorry.write_text("def H1 : Prop := True\ntheorem main : True := by sorry\n", encoding="utf-8")
        for idx in range(15):
            sf = self.cfg.paths.worker_scratch("a") / f"probe_{idx:02d}.lean"
            sf.write_text("#check Nat\n", encoding="utf-8")
            t = time.time() + 5 + idx
            os.utime(sf, (t, t))

        spot = run_spot_check(self.cfg, recent_minutes=60, worker="worker-a")
        names_a = [f["name"] for f in spot["workers"]["a"]]
        self.assertIn("short.lean", names_a)
        self.assertIn("foo.R1.lean", names_a)
        self.assertEqual(spot["flagged_files"], 2)

    def test_overseer_audit_flags_and_heartbeats(self) -> None:
        # D1.4: wall-clock claimed_utc >= 30m triggers CLAIM_OVER_20M even after heartbeat_worker_locks
        claim_problem(self.cfg, "a", "mo-old.R1.H1", skip_remote_check=True)
        lp = self.cfg.paths.claims_dir / "mo-old.R1.H1.lock"
        meta = json.loads(lp.read_text(encoding="utf-8"))
        meta["claimed_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 30 * 60))
        lp.write_text(json.dumps(meta), encoding="utf-8")
        heartbeat_worker_locks(self.cfg, "a")

        # D1.12: submit_ok (touch_hb=False) preserves 30m-old worker heartbeat -> IDLE_OR_STALLED fires
        hb_a = self.cfg.paths.heartbeats_dir / "a.json"
        hb_a.write_text(json.dumps({"worker": "a", "kind": "handoff", "ts_epoch": time.time() - 30 * 60}), encoding="utf-8")
        log_event(self.cfg, "solver-a", "submit_ok", touch_hb=False, problem="mo-prev")

        # 6 compile_lint_fail events on worker b -> HIGH_COMPILE_RETRY_BURN (NOT ZERO_COMPILE_SHOPPING)
        for _ in range(6):
            log_event(self.cfg, "b", "compile_lint_fail", file="x.lean")
        # 4 discovers on worker c with 0 compiles -> ZERO_COMPILE_SHOPPING
        for _ in range(4):
            log_event(self.cfg, "c", "discover")

        # D1.11: live verifying submitter heartbeat >150s old must NOT trigger SUBMITTER_OFFLINE_WITH_PENDING
        (self.cfg.paths.handoff_pending / "1_solver-a_mo-x.json").write_text(json.dumps({"problem": "mo-x"}), encoding="utf-8")
        (self.cfg.paths.handoff_dir / "daemon_submitter.heartbeat").write_text(
            json.dumps({"pid": os.getpid(), "ts_epoch": time.time() - 165.0, "state": "verifying"}),
            encoding="utf-8",
        )
        # Unread inbox on b + repeated send failures in results.jsonl + stale queue
        post_inbox_message(self.cfg, "b", "Fix lint", severity="warn")
        for _ in range(3):
            append_jsonl(self.cfg.paths.handoff_results, {"kind": "send", "rc": 1})
        self.cfg.paths.tree_queue.write_text(
            json.dumps({"refreshed_epoch": time.time() - 7200, "items": []}), encoding="utf-8"
        )
        # Parallel-branch lock collision across b & c + unconfigured worker z
        with contextlib.redirect_stderr(io.StringIO()):
            claim_problem(self.cfg, "b", "mo-col.R1.H1", skip_remote_check=True)
        (self.cfg.paths.claims_dir / "mo-col.R2.H1.lock").write_text(
            json.dumps({"solver": "z", "problem": "mo-col.R2.H1", "claimed_utc": "2026-12-26T00:00:00Z"}),
            encoding="utf-8",
        )

        with mock.patch("lts_fleet.overseer.probe_host", return_value=HostSnapshot("linux", 8, 32.0, 20.0, 12.0, 37.5, 1.2)):
            rep = run_audit(self.cfg, window_minutes=20)
        by_w = {w["worker"]: w for w in rep["workers"]}
        self.assertTrue(any("CLAIM_OVER_20M" in f for f in by_w["a"]["flags"]))
        self.assertTrue(any("IDLE_OR_STALLED" in f for f in by_w["a"]["flags"]))
        self.assertTrue(any("HIGH_COMPILE_RETRY_BURN" in f for f in by_w["b"]["flags"]))
        self.assertNotIn("ZERO_COMPILE_SHOPPING", by_w["b"]["flags"])
        self.assertEqual(by_w["b"]["unread_inbox"], 1)
        self.assertIn("ZERO_COMPILE_SHOPPING", by_w["c"]["flags"])
        self.assertIn("z", by_w)
        self.assertIn("UNCONFIGURED_WORKER", by_w["z"]["flags"])

        ff = " ".join(rep["fleet_flags"])
        self.assertNotIn("SUBMITTER_OFFLINE_WITH_PENDING", ff)
        self.assertIn("REPEATED_SEND_FAILURES", ff)
        self.assertIn("QUEUE_STALE", ff)
        self.assertIn("LOCK_COLLISION", ff)

        # Dead submitter PID with pending + processing + unsent queue.tsv -> flags fire!
        (self.cfg.paths.handoff_dir / "daemon_submitter.heartbeat").write_text(
            json.dumps({"pid": 99999999, "ts_epoch": time.time() - 5, "state": "idle"}),
            encoding="utf-8",
        )
        (self.cfg.paths.handoff_processing / "submitter__1_solver-a_mo-y.json").write_text(
            json.dumps({"problem": "mo-y"}), encoding="utf-8"
        )
        (self.cfg.paths.submitter_oma("submitter") / ".oma" / "batch" / "queue.tsv").write_text(
            "proofs/q.lean\tabc\n", encoding="utf-8"
        )
        with mock.patch("lts_fleet.overseer.probe_host", return_value=HostSnapshot("linux", 8, 32.0, 20.0, 12.0, 37.5)):
            rep2 = run_audit(self.cfg, window_minutes=20)
        ff2 = " ".join(rep2["fleet_flags"])
        self.assertIn("SUBMITTER_OFFLINE_WITH_PENDING", ff2)
        self.assertIn("STALE_PROCESSING", ff2)
        self.assertIn("OFFLINE_SUBMITTER_UNSENT", ff2)

    def test_inbox_maildir_concurrency_nudge_argv_and_jsonl_durability(self) -> None:
        # D1.1: nudge_command_argv runs with shell=False, survives shell metachars & JSON braces, logs hook fail
        marker = self.ws / "pwned_marker"
        hook_out = self.ws / "hook_env.json"
        hook_script = self.ws / "hook.py"
        hook_script.write_text(
            "import json, os, pathlib, sys\n"
            "pathlib.Path(sys.argv[1]).write_text(json.dumps({\n"
            "  'w': os.environ.get('LTS_WORKER'), 's': os.environ.get('LTS_SEVERITY'),\n"
            "  'm': os.environ.get('LTS_MESSAGE'), 'arg2': sys.argv[2]\n"
            "}), encoding='utf-8')\n",
            encoding="utf-8",
        )
        self.cfg.data["overseer"]["nudge_command_argv"] = [
            sys.executable,
            str(hook_script),
            str(hook_out),
            '{"text":"literal-braces"}',
        ]
        payload = f'$(touch "{marker}"); `touch "{marker}"`; "; touch "{marker}"; #'
        rec1 = post_inbox_message(self.cfg, "a", payload, severity="urgent")
        rec2 = post_inbox_message(self.cfg, "a", "second urgent notice", severity="warn")
        self.assertNotEqual(rec1["id"], rec2["id"])
        self.assertFalse(marker.exists())
        captured = json.loads(hook_out.read_text(encoding="utf-8"))
        self.assertEqual(captured["w"], "a")
        self.assertEqual(captured["arg2"], '{"text":"literal-braces"}')

        # Failing hook logs nudge_hook_fail without crashing
        self.cfg.data["overseer"]["nudge_command_argv"] = [sys.executable, "-c", "import sys; sys.exit(3)"]
        with contextlib.redirect_stderr(io.StringIO()):
            post_inbox_message(self.cfg, "a", "triggers fail", severity="info")
        ev_kinds = [e.get("kind") for e in read_events(self.cfg)]
        self.assertIn("nudge_hook_fail", ev_kinds)

        # External hook suppressed while paused (D1.18)
        hook_out.unlink()
        self.cfg.data["overseer"]["nudge_command_argv"] = [sys.executable, str(hook_script), str(hook_out), "{}"]
        pause_fleet(self.cfg, reason="test")
        post_inbox_message(self.cfg, "a", "during pause", severity="info")
        self.assertFalse(hook_out.exists())
        resume_fleet(self.cfg)

        # Selective --id ack preserves newer unread messages (D1.8)
        self.assertEqual(ack_inbox(self.cfg, "a", msg_ids=[rec1["id"]]), 1)
        unread_ids = {m["id"] for m in read_inbox(self.cfg, "a", unread_only=True)}
        self.assertNotIn(rec1["id"], unread_ids)
        self.assertIn(rec2["id"], unread_ids)
        all_msgs = read_inbox(self.cfg, "a", unread_only=False)
        self.assertTrue(any(m["id"] == rec1["id"] and m["acked"] for m in all_msgs))

        # surface_unread_notices writes strictly to stderr (never stdout) and includes IDs (D1.16)
        out_buf, err_buf = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            n_surf = surface_unread_notices(self.cfg, "a")
        self.assertGreaterEqual(n_surf, 1)
        self.assertEqual(out_buf.getvalue(), "")
        self.assertIn(rec2["id"], err_buf.getvalue())

        # Multi-threaded concurrent post + ack loses ZERO newly posted messages (D1.8 / X1.14)
        errors: list[Exception] = []
        posted_ids: list[str] = []

        def _poster() -> None:
            try:
                for i in range(25):
                    r = post_inbox_message(self.cfg, "c", f"msg-{i}", severity="info")
                    posted_ids.append(r["id"])
            except Exception as exc:
                errors.append(exc)

        def _acker() -> None:
            try:
                for _ in range(25):
                    ack_inbox(self.cfg, "c")
                    time.sleep(0.002)
            except Exception as exc:
                errors.append(exc)

        t1 = threading.Thread(target=_poster)
        t2 = threading.Thread(target=_acker)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        self.assertEqual(errors, [])
        all_c = {m["id"] for m in read_inbox(self.cfg, "c", unread_only=False)}
        self.assertTrue(set(posted_ids).issubset(all_c))

        # X1.14: torn final JSONL line does not swallow the next appended valid record
        torn = self.cfg.paths.events_file
        torn.write_bytes(b'{"partial_corrupt": 1')
        log_event(self.cfg, "a", "after_torn_line", ok=True)
        evs = read_events(self.cfg)
        self.assertTrue(any(e.get("kind") == "after_torn_line" for e in evs))

    def test_prune_scratch_scoping_dry_run_and_validation(self) -> None:
        old_a = self.cfg.paths.worker_scratch("a") / "old_a.lean"
        new_a = self.cfg.paths.worker_scratch("a") / "new_a.lean"
        old_b = self.cfg.paths.worker_scratch("b") / "old_b.lean"
        old_a.write_text("a", encoding="utf-8")
        new_a.write_text("n", encoding="utf-8")
        old_b.write_text("b", encoding="utf-8")
        old_ts = time.time() - 48 * 3600
        os.utime(old_a, (old_ts, old_ts))
        os.utime(old_b, (old_ts, old_ts))

        with self.assertRaises(ValueError):
            prune_scratch(self.cfg, older_than_hours=0)

        dry = prune_scratch(self.cfg, older_than_hours=24.0, dry_run=True, worker="a")
        self.assertEqual(dry["files"], 1)
        self.assertTrue(old_a.exists())
        self.assertTrue(old_b.exists())

        res = prune_scratch(self.cfg, older_than_hours=24.0, dry_run=False, worker="a")
        self.assertEqual(res["files"], 1)
        self.assertFalse(old_a.exists())
        self.assertTrue(new_a.exists())
        self.assertTrue(old_b.exists())  # worker b untouched!
        self.assertTrue(any(e.get("kind") == "prune_scratch" for e in read_events(self.cfg)))

    def test_backend_plugin_seam_and_live_config_reload(self) -> None:
        b_local = load_backend(self.cfg)
        self.assertIsInstance(b_local, LocalBackend)
        self.assertIsInstance(b_local, ComputeBackend)

        # A1.17: editing aggressiveness in fleet.config.json is reloaded live by LocalBackend._budget()
        self.assertEqual(b_local._budget().aggressiveness, "balanced")
        cfg_data = json.loads(self.cfg_path.read_text(encoding="utf-8"))
        cfg_data["aggressiveness"] = "quiet"
        self.cfg_path.write_text(json.dumps(cfg_data), encoding="utf-8")
        os.utime(self.cfg_path, (time.time() + 2, time.time() + 2))
        self.assertEqual(b_local._budget().aggressiveness, "quiet")

        # D1.23: load via __name__ to avoid double-importing tests.test_fleet
        self.cfg.data["backend"] = {"provider": f"{__name__}:_DummyRemoteBackend", "options": {"x": 1}}
        b_custom = load_backend(self.cfg)
        self.assertEqual(b_custom.name, "dummy-remote")
        self.assertEqual(b_custom.options, {"x": 1})

        self.cfg.data["backend"] = {"provider": "nonexistent_mod_xyz:NoSuchClass"}
        with self.assertRaises(Exception):
            load_backend(self.cfg)

    def test_cli_smoke_captured_stdout(self) -> None:
        buf = io.StringIO()
        with mock.patch("lts_fleet.cli.probe_host", return_value=HostSnapshot("linux", 8, 32.0, 20.0, 12.0, 37.5)), \
             mock.patch("lts_fleet.overseer.probe_host", return_value=HostSnapshot("linux", 8, 32.0, 20.0, 12.0, 37.5)), \
             contextlib.redirect_stdout(buf):
            self.assertEqual(cli_main(["--config", str(self.cfg_path), "resources", "--compare"]), 0)
            self.assertEqual(cli_main(["--config", str(self.cfg_path), "status"]), 0)
            self.assertEqual(cli_main(["--config", str(self.cfg_path), "overseer", "spot-check"]), 0)
        out = buf.getvalue()
        self.assertIn("Profile comparison", out)
        self.assertIn("OVERSEER AUDIT", out)
        self.assertIn("PRIMARY-ARTIFACT SPOT-CHECK", out)

    def test_no_private_secrets_or_personal_paths_in_repo(self) -> None:
        """D1.13: Scan tracked repo files only (never gitignored clones/configs) including this test file."""
        # Build regex parts via concatenation so this file itself can be scanned without self-matching
        p_priv = "BEGIN (?:OPENSSH|RSA|EC|DSA|ENCRYPTED )?PRIVATE " + "KEY"
        p_ghp = "gh[oprsu]_" + "[A-Za-z0-9_]{20,}"
        p_pat = "github_" + "pat_[A-Za-z0-9_]{20,}"
        p_aws = "AK" + "IA[0-9A-Z]{16}"
        p_win = r"[A-Za-z]:(?:\\\\|\\|/)Users(?:\\\\|\\|/)[A-Za-z0-9._-]+"
        p_wsl = "/mnt/[a-z]/Users" + "/[A-Za-z0-9._-]+"
        p_mac = "/Users" + "/[A-Za-z0-9._-]+"
        p_lin = "/home" + "/[A-Za-z0-9._-]+"
        forbidden = re.compile("|".join([p_priv, p_ghp, p_pat, p_aws, p_win, p_wsl, p_mac, p_lin]), re.I)

        files: list[Path] = []
        if (REPO_ROOT / ".git").exists():
            res = subprocess.run(
                ["git", "-C", str(REPO_ROOT), "ls-files", "-z"],
                capture_output=True,
                timeout=15,
            )
            if res.returncode == 0:
                for raw_rel in res.stdout.split(b"\x00"):
                    if not raw_rel:
                        continue
                    fp = REPO_ROOT / raw_rel.decode("utf-8", errors="replace")
                    if fp.is_file():
                        files.append(fp)
        if not files:
            skip_dirs = {
                ".git", "__pycache__", "open-math-agents", "formal-conjectures",
                "workers", "claims", "logs", "scratch", ".venv", "venv", "build", "dist",
            }
            skip_files = {"fleet.config.json", "submit.env", ".env"}
            for fp in REPO_ROOT.rglob("*"):
                if not fp.is_file():
                    continue
                if any(part in skip_dirs or part.endswith(".egg-info") for part in fp.parts):
                    continue
                if fp.name in skip_files:
                    continue
                files.append(fp)

        leaks: list[str] = []
        for fp in files:
            txt = fp.read_text(encoding="utf-8", errors="replace")
            m = forbidden.search(txt)
            if m:
                leaks.append(f"{fp.relative_to(REPO_ROOT)}: matched '{m.group(0)}'")
        self.assertEqual(leaks, [], f"Leaked secrets or personal paths found: {leaks}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
