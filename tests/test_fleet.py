"""Hardened core & security stdlib unittest suite for lefttosolve-fleet (100% offline)."""
from __future__ import annotations

import contextlib
import io
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from lts_fleet.auditor import (
    FAMILY_BLOCK_THRESHOLDS,
    audit_statement_file,
    audit_statement_text,
    detect_problem_family,
)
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
    block_external,
    claim_problem,
    clear_worker_cooldown,
    compact_raced_cache,
    expand_with_twins,
    find_fleet_skip,
    find_raced_cache,
    find_skipped_siblings,
    get_active_cooldowns,
    halt_state,
    heartbeat_worker_locks,
    is_paused,
    is_worker_cooling_down,
    lease_target_id,
    lineage_ids,
    list_active_locks,
    match_transient_skip_reason,
    parse_batch_tsv_entries,
    prune_stale,
    read_external_blocker,
    release_problem,
    renew_problem,
    set_worker_cooldown,
    unblock_external,
)
from lts_fleet.cli import main as cli_main
from lts_fleet.config import (
    MAX_WORKERS,
    FleetConfig,
    is_link_or_junction,
    is_reserved_worker_id,
    normalize_pools,
    normalize_worker_id,
)
from lts_fleet.daemon_ctl import _spawn_detached, expected_daemons
from lts_fleet.events import (
    ack_inbox,
    append_jsonl,
    log_event,
    post_inbox_message,
    read_events,
    read_inbox,
    surface_unread_notices,
)
from lts_fleet.inliner import inline_root_proof
from lts_fleet.overseer import (
    inspect_lean_artifact,
    pause_fleet,
    prune_merged_artifacts,
    prune_scratch,
    resume_fleet,
    run_audit,
    run_spot_check,
)
from lts_fleet.rescue import (
    analyze_partial_lean,
    claim_rescue_bundle,
    create_rescue_bundle,
    get_rescue_bundle,
    list_rescue_bundles,
    prune_stale_rescues,
    resolve_rescue_bundle,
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
from lts_fleet.setup_init import _create_dir_link, _hardlink_or_copy_tree, _rmtree_safe
from lts_fleet.submitter import handoff_proof, normalize_batch_tsv_crlf
from lts_fleet.systematize import (
    log_sys_fix,
    log_sys_harvest,
    log_sys_nudge,
    read_ledger,
    summarize_ledger,
)

_ENV_KEYS_TO_ISOLATE = (
    "OMA_GITHUB_HANDLE",
    "LTS_AGGRESSIVENESS",
    "LTS_FLEET_CONFIG",
    "OMA_SUBMIT",
    "OMA_SUBMIT_KEY",
    "ELAN_HOME",
    "LTS_FLEET_ALLOW_PLUGINS",
    "LTS_FLEET_TRUSTED_PLUGIN_ROOTS",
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
        # Isolate host env vars cleanly so active fleet shells never contaminate tests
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
                "schema_version": 2,
                "github_handle": "testuser",
                "workspace_dir": str(self.ws),
                "pools": [
                    {
                        "name": "default",
                        "workers": 3,
                        "worker_names": ["a", "b", "c"],
                    }
                ],
                "submission": {"submitters": 1},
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
        # No dead scalar lean_threads key; declarative lean_threads_rules present
        for prof in AGGRESSIVENESS_PROFILES.values():
            self.assertNotIn("lean_threads", prof)
            self.assertIn("lean_threads_rules", prof)

        host_64 = HostSnapshot("linux", 24, 64.0, 50.0, 14.0, 21.9)
        q = compute_budget("quiet", host=host_64)
        b = compute_budget("balanced", host=host_64)
        m = compute_budget("max", host=host_64)
        self.assertLess(q.max_concurrent_compiles, b.max_concurrent_compiles)
        self.assertLess(b.max_concurrent_compiles, m.max_concurrent_compiles)
        self.assertEqual((q.lean_threads, b.lean_threads, m.lean_threads), (1, 2, 2))
        self.assertEqual((q.lean_memory_mb, b.lean_memory_mb, m.lean_memory_mb), (6144, 8192, 10240))
        self.assertGreater(q.ram_reserve_gb, b.ram_reserve_gb)
        self.assertGreater(b.ram_reserve_gb, m.ram_reserve_gb)
        self.assertLessEqual(m.recommended_workers, 10)
        # 16 CPUs / 64 GB: -j 1-first sizing keeps full RAM slots before raising threads
        host_16 = HostSnapshot("linux", 16, 64.0, 50.0, 14.0, 21.9)
        self.assertEqual(compute_budget("balanced", host=host_16).lean_threads, 1)
        self.assertEqual(compute_budget("max", host=host_16).lean_threads, 1)

        # CPU threshold checks on 32 GB (slots stay monotonic; threads scale up only with surplus cores)
        self.assertEqual(compute_budget("balanced", host=HostSnapshot("linux", 4, 32.0, 24.0, 8.0, 25.0)).lean_threads, 1)
        self.assertEqual(compute_budget("balanced", host=HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0)).max_concurrent_compiles, 5)
        self.assertEqual(compute_budget("balanced", host=HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0)).lean_threads, 1)
        self.assertEqual(compute_budget("balanced", host=HostSnapshot("linux", 16, 32.0, 24.0, 8.0, 25.0)).lean_threads, 2)
        self.assertEqual(compute_budget("max", host=HostSnapshot("linux", 4, 32.0, 24.0, 8.0, 25.0)).lean_threads, 1)
        self.assertEqual(compute_budget("max", host=HostSnapshot("linux", 6, 32.0, 24.0, 8.0, 25.0)).max_concurrent_compiles, 6)
        self.assertEqual(compute_budget("max", host=HostSnapshot("linux", 6, 32.0, 24.0, 8.0, 25.0)).lean_threads, 1)
        self.assertEqual(compute_budget("max", host=HostSnapshot("linux", 12, 32.0, 24.0, 8.0, 25.0)).lean_threads, 2)

        # Monotonicity across 1..64 CPUs for every profile and RAM tier
        for ram_gb in (16.0, 32.0, 64.0, 128.0):
            for mode in ("quiet", "balanced", "max"):
                prev_slots = 0
                prev_workers = 0
                for cpus in range(1, 65):
                    snap = HostSnapshot("linux", cpus, ram_gb, ram_gb * 0.8, ram_gb * 0.2, 20.0)
                    cur = compute_budget(mode, host=snap)
                    self.assertGreaterEqual(
                        cur.max_concurrent_compiles,
                        prev_slots,
                        f"slot cliff for mode={mode} ram={ram_gb} cpus={cpus}",
                    )
                    self.assertGreaterEqual(
                        cur.recommended_workers,
                        prev_workers,
                        f"worker cliff for mode={mode} ram={ram_gb} cpus={cpus}",
                    )
                    prev_slots = cur.max_concurrent_compiles
                    prev_workers = cur.recommended_workers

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
        # macOS: non-overlapping pages (purgeable NOT added on top of inactive) + 16 KiB page size
        fake_vm = (
            "Mach Virtual Memory Statistics: (page size of 16384 bytes)\n"
            "Pages free:                             10000.\n"
            "Pages active:                           20000.\n"
            "Pages inactive:                         30000.\n"
            "Pages speculative:                      5000.\n"
            "Pages purgeable:                        25000.\n"
        )
        with mock.patch("lts_fleet.resources._MAC_HW_MEMSIZE_CACHE", None), \
             mock.patch("lts_fleet.resources.subprocess.check_output") as m_co:
            m_co.side_effect = [str(16 * 1024**3) + "\n", fake_vm]
            total_gb, avail_gb = _probe_memory_macos()
        self.assertAlmostEqual(total_gb, 16.0, places=2)
        expected_avail = (10000 + 30000 + 5000) * 16384 / (1024**3)
        self.assertAlmostEqual(avail_gb, expected_avail, places=2)

        # Nested cgroup v2 with inactive_file subtraction & host clamp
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

        # POSIX never emits preexec_fn; Windows max inherits priority (0) with CREATE_NO_WINDOW
        b_bal = compute_budget("balanced", host=HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0))
        b_max = compute_budget("max", host=HostSnapshot("win32", 8, 32.0, 24.0, 8.0, 25.0))
        with mock.patch("lts_fleet.resources.sys.platform", "linux"):
            self.assertNotIn("preexec_fn", subprocess_priority_kwargs(b_bal))
        with mock.patch("lts_fleet.resources.sys.platform", "win32"):
            kw = subprocess_priority_kwargs(b_max)
            self.assertEqual(
                kw.get("creationflags"),
                int(getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)),
            )
            if hasattr(subprocess, "STARTUPINFO"):
                si = kw.get("startupinfo")
                self.assertIsNotNone(si)
                self.assertTrue(si.dwFlags & int(getattr(subprocess, "STARTF_USESHOWWINDOW", 0x00000001)))
                self.assertEqual(si.wShowWindow, 0)

        # run_managed_subprocess kills grandchild tree promptly on timeout without hanging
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
        # Separate fresh-timestamp dead-PID reap from 3600s age reap
        dead_fresh = self.cfg.paths.slots_dir / "slot_00.lock"
        dead_fresh.write_text(
            json.dumps({"pid": 99999999, "label": "fresh-dead", "ts": time.time(), "token": "t0"}),
            encoding="utf-8",
        )
        # Also plant a stale boot-id / old wait ticket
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

        # Cold-start ramp & low RAM must block slot 2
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

        # Token ownership guard: overwriting slot_00 token prevents stale g1.release() from deleting it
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
        # Depth >= 2 reduction ancestors & lease_target_id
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

        # 3. Ownership check on renew & release
        self.assertFalse(renew_problem(self.cfg, "b", "mo-12345.R1.H1").ok)
        self.assertFalse(release_problem(self.cfg, "b", "mo-12345.R1.H1").ok)
        self.assertTrue((self.cfg.paths.claims_dir / "mo-12345.R1.H1.lock").exists())
        self.assertTrue(renew_problem(self.cfg, "a", "mo-12345.R1.H1").ok)

        # 4. Sibling duplicate, max claims, parallel branch, deep spam, non-math tier-3 (math conjectures allowed by default)
        from lts_fleet.safety_triggers import record_safety_trigger_incident

        self.assertEqual(claim_problem(self.cfg, "b", "mo-12345.R1.H1", skip_remote_check=True).exit_code, RC_ALREADY_CLAIMED)
        self.assertEqual(claim_problem(self.cfg, "a", "mo-99999.R1.H1", skip_remote_check=True).exit_code, RC_MAX_CLAIMS)
        self.assertEqual(claim_problem(self.cfg, "b", "mo-12345.R2.H1", skip_remote_check=True).exit_code, RC_PARALLEL_SIBLING)
        self.assertEqual(claim_problem(self.cfg, "b", "foo.R1.H1.R1.H1.R1.H1.R1.H1", skip_remote_check=True).exit_code, RC_DEEP_SPAM_BLOCKED)
        for idx in (1, 2):
            record_safety_trigger_incident(
                self.cfg,
                target_id="mo-104444.R1.H1",
                harness=self.cfg.worker_harness("b"),
                model=self.cfg.worker_model("b"),
                trigger_type="cyber",
                worker=f"w{idx}",
                session_id=f"s{idx}",
                source="api_refusal",
            )
        self.assertEqual(claim_problem(self.cfg, "b", "mo-104444.R1.H1", skip_remote_check=True).exit_code, RC_TIER3_BLOCKED)
        for allowed_pid in ("phys-fluid-sim.R1.H1", "Collatz.conjecture.R1.H1"):
            r_ok = claim_problem(self.cfg, "b", allowed_pid, skip_remote_check=True)
            self.assertTrue(r_ok.ok, (allowed_pid, r_ok.message))
            release_problem(self.cfg, "b", allowed_pid)

        # 5. Release with objective defect persists skip BEFORE unlink and deletes lock
        with mock.patch("lts_fleet.claims._release_worker_desk_lease", side_effect=RuntimeError("net err")):
            try:
                release_problem(self.cfg, "a", "mo-12345.R1.H1", reason="false counterexample n=3")
            except RuntimeError:
                pass
        self.assertIsNotNone(find_fleet_skip(self.cfg, "mo-12345.R1.H1.lean"))  # .lean stripped!
        (self.cfg.paths.claims_dir / "mo-12345.R1.H1.lock").unlink(missing_ok=True)
        self.assertEqual(claim_problem(self.cfg, "b", "mo-12345.R1.H1", skip_remote_check=True).exit_code, RC_SKIP_LISTED)

        # 6. Bare reported_solved_elsewhere rejected, combined math reason accepted
        self.assertFalse(add_fleet_skip(self.cfg, "mo-77777", "b", "reported_solved_elsewhere"))
        self.assertIsNone(find_fleet_skip(self.cfg, "mo-77777"))
        self.assertTrue(add_fleet_skip(self.cfg, "mo-77778", "b", "reported_solved_elsewhere; false statement counterexample n=3"))

        # 7. Pause & PROJECT_PAUSED.flag scope + >60m pre-pause lock preservation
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

        # 8. 0-byte orphan lock >15s reaped by prune_stale, and raced_cache dedup/compaction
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

        # Valid proof with lease preserved if atomic replace fails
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

        # site.tsv explicit tab-column parsing (rejected rows excluded!)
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
        # Clean fleet and clean workers with zero flags emit NO_AUTO_FLAGS
        with mock.patch(
            "lts_fleet.overseer.probe_host",
            return_value=HostSnapshot("linux", 8, 32.0, 20.0, 12.0, 37.5, 1.2),
        ):
            clean_rep = run_audit(self.cfg, window_minutes=20)
        self.assertEqual(clean_rep["fleet_flags"], ["NO_AUTO_FLAGS"])
        for w_entry in clean_rep["workers"]:
            self.assertEqual(w_entry["flags"], ["NO_AUTO_FLAGS"])

        # Wall-clock claimed_utc >= 30m triggers CLAIM_OVER_20M even after heartbeat_worker_locks
        claim_problem(self.cfg, "a", "mo-old.R1.H1", skip_remote_check=True)
        lp = self.cfg.paths.claims_dir / "mo-old.R1.H1.lock"
        meta = json.loads(lp.read_text(encoding="utf-8"))
        meta["claimed_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 30 * 60))
        lp.write_text(json.dumps(meta), encoding="utf-8")
        heartbeat_worker_locks(self.cfg, "a")

        # submit_ok (touch_hb=False) preserves 30m-old worker heartbeat, while fresh active lock hb keeps worker alive
        hb_a = self.cfg.paths.heartbeats_dir / "a.json"
        hb_a.write_text(json.dumps({"worker": "a", "kind": "handoff", "ts_epoch": time.time() - 30 * 60}), encoding="utf-8")
        log_event(self.cfg, "solver-a", "submit_ok", touch_hb=False, problem="mo-prev")

        # 6 compile_lint_fail events on worker b -> HIGH_COMPILE_RETRY_BURN (NOT ZERO_COMPILE_SHOPPING)
        for _ in range(6):
            log_event(self.cfg, "b", "compile_lint_fail", file="x.lean")
        # 4 discovers on worker c with 0 compiles -> ZERO_COMPILE_SHOPPING
        for _ in range(4):
            log_event(self.cfg, "c", "discover")

        # Live verifying submitter heartbeat >150s old must NOT trigger SUBMITTER_OFFLINE_WITH_PENDING
        (self.cfg.paths.handoff_pending / "1_solver-a_mo-x.json").write_text(json.dumps({"problem": "mo-x"}), encoding="utf-8")
        (self.cfg.paths.handoff_dir / "daemon_submitter.heartbeat").write_text(
            json.dumps({"pid": os.getpid(), "ts_epoch": time.time() - 165.0, "state": "verifying"}),
            encoding="utf-8",
        )
        # Unread inbox on b + repeated send failures in results.jsonl (real submitter.py schema) + stale queue
        post_inbox_message(self.cfg, "b", "Fix lint", severity="warn")
        for _ in range(3):
            append_jsonl(
                self.cfg.paths.handoff_results,
                {
                    "ts": "2026-12-26T00:00:00Z",
                    "event": "send",
                    "submitter": "submitter",
                    "files": 2,
                    "rc": 1,
                },
            )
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
        self.assertGreaterEqual(by_w["a"]["hb_age_min"], 25.0)
        self.assertLess(by_w["a"]["idle_min"], 1.0)
        self.assertFalse(any("IDLE_OR_STALLED" in f for f in by_w["a"]["flags"]))
        self.assertTrue(any("HIGH_COMPILE_RETRY_BURN" in f for f in by_w["b"]["flags"]))
        self.assertNotIn("ZERO_COMPILE_SHOPPING", by_w["b"]["flags"])
        self.assertEqual(by_w["b"]["unread_inbox"], 1)
        self.assertIn("ZERO_COMPILE_SHOPPING", by_w["c"]["flags"])
        self.assertIn("z", by_w)
        self.assertIn("UNCONFIGURED_WORKER", by_w["z"]["flags"])

        ff = " ".join(rep["fleet_flags"])
        self.assertNotIn("SUBMITTER_OFFLINE_WITH_PENDING", ff)
        self.assertIn("REPEATED_SEND_FAILURES", ff)
        self.assertEqual(rep["submitter"]["consecutive_send_failures"], 3)
        self.assertIn("QUEUE_STALE", ff)
        self.assertIn("LOCK_COLLISION", ff)

        # Once active lock is gone, stale heartbeat (preserved across touch_hb=False) trips IDLE_OR_STALLED
        release_problem(self.cfg, "a", "mo-old.R1.H1")
        hb_a.write_text(json.dumps({"worker": "a", "kind": "handoff", "ts_epoch": time.time() - 30 * 60}), encoding="utf-8")
        log_event(self.cfg, "solver-a", "submit_ok", touch_hb=False, problem="mo-prev-2")

        # Verify legacy `"kind": "send"` schema still triggers REPEATED_SEND_FAILURES (after a reset row)
        self.cfg.paths.handoff_results.unlink(missing_ok=True)
        append_jsonl(
            self.cfg.paths.handoff_results,
            {"ts": "2026-12-26T00:00:00Z", "event": "send", "submitter": "submitter", "files": 1, "rc": 0},
        )
        for _ in range(3):
            append_jsonl(self.cfg.paths.handoff_results, {"kind": "send", "rc": 1})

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
            rep2 = run_audit(self.cfg, window_minutes=20, pool_status={"pools": []})
        by_w2 = {w["worker"]: w for w in rep2["workers"]}
        self.assertTrue(any("IDLE_OR_STALLED" in f for f in by_w2["a"]["flags"]))
        ff2 = " ".join(rep2["fleet_flags"])
        self.assertIn("SUBMITTER_OFFLINE_WITH_PENDING", ff2)
        self.assertIn("STALE_PROCESSING", ff2)
        self.assertIn("OFFLINE_SUBMITTER_UNSENT", ff2)
        self.assertIn("REPEATED_SEND_FAILURES", ff2)
        self.assertEqual(rep2["submitter"]["consecutive_send_failures"], 3)

    def test_inbox_maildir_concurrency_nudge_argv_and_jsonl_durability(self) -> None:
        # nudge_command_argv runs with shell=False, survives shell metachars & JSON braces, logs hook fail
        marker = self.ws / "pwned_marker"
        hook_out = self.ws / "hook_env.json"
        hook_script = self.ws / "hook.py"
        hook_script.write_text(
            "import json, os, pathlib, sys\n"
            "pathlib.Path(sys.argv[1]).write_text(json.dumps({\n"
            "  'w': os.environ.get('LTS_WORKER'), 's': os.environ.get('LTS_SEVERITY'),\n"
            "  'm': os.environ.get('LTS_MESSAGE'), 'arg2': sys.argv[2],\n"
            "  'trusted_roots': os.environ.get('LTS_FLEET_TRUSTED_PLUGIN_ROOTS')\n"
            "}), encoding='utf-8')\n",
            encoding="utf-8",
        )
        self.cfg.data["overseer"]["nudge_command_argv"] = [
            sys.executable,
            str(hook_script),
            str(hook_out),
            '{"text":"literal-braces"}',
        ]
        # Untrusted workspace (and legacy global bypass) skips external nudge_command_argv hook safely
        with contextlib.redirect_stderr(io.StringIO()):
            rec_untrusted = post_inbox_message(self.cfg, "a", "untrusted hook check", severity="info")
        self.assertEqual(rec_untrusted.get("nudge_hook_skipped"), "untrusted_workspace")
        self.assertFalse(hook_out.exists())
        self.assertEqual(ack_inbox(self.cfg, "a", msg_ids=[rec_untrusted["id"]]), 1)

        with mock.patch.dict(os.environ, {"LTS_FLEET_ALLOW_PLUGINS": "1"}), \
             contextlib.redirect_stderr(io.StringIO()):
            rec_legacy = post_inbox_message(self.cfg, "a", "legacy bypass check", severity="info")
        self.assertEqual(rec_legacy.get("nudge_hook_skipped"), "untrusted_workspace")
        self.assertFalse(hook_out.exists())
        self.assertEqual(ack_inbox(self.cfg, "a", msg_ids=[rec_legacy["id"]]), 1)

        payload = f'$(touch "{marker}"); `touch "{marker}"`; "; touch "{marker}"; #'
        with mock.patch.dict(os.environ, {"LTS_FLEET_TRUSTED_PLUGIN_ROOTS": str(self.cfg.paths.root)}):
            rec1 = post_inbox_message(self.cfg, "a", payload, severity="urgent")
            rec2 = post_inbox_message(self.cfg, "a", "second urgent notice", severity="warn")
            self.assertNotEqual(rec1["id"], rec2["id"])
            self.assertFalse(marker.exists())
            captured = json.loads(hook_out.read_text(encoding="utf-8"))
            self.assertEqual(captured["w"], "a")
            self.assertEqual(captured["arg2"], '{"text":"literal-braces"}')
            self.assertIsNone(captured["trusted_roots"])

            # Failing hook logs nudge_hook_fail without crashing
            self.cfg.data["overseer"]["nudge_command_argv"] = [sys.executable, "-c", "import sys; sys.exit(3)"]
            with contextlib.redirect_stderr(io.StringIO()):
                post_inbox_message(self.cfg, "a", "triggers fail", severity="info")
            ev_kinds = [e.get("kind") for e in read_events(self.cfg)]
            self.assertIn("nudge_hook_fail", ev_kinds)

            # External hook suppressed while paused
            hook_out.unlink()
            self.cfg.data["overseer"]["nudge_command_argv"] = [sys.executable, str(hook_script), str(hook_out), "{}"]
            pause_fleet(self.cfg, reason="test")
            post_inbox_message(self.cfg, "a", "during pause", severity="info")
            self.assertFalse(hook_out.exists())
            resume_fleet(self.cfg)

        # Selective --id ack preserves newer unread messages
        self.assertEqual(ack_inbox(self.cfg, "a", msg_ids=[rec1["id"]]), 1)
        unread_ids = {m["id"] for m in read_inbox(self.cfg, "a", unread_only=True)}
        self.assertNotIn(rec1["id"], unread_ids)
        self.assertIn(rec2["id"], unread_ids)
        all_msgs = read_inbox(self.cfg, "a", unread_only=False)
        self.assertTrue(any(m["id"] == rec1["id"] and m["acked"] for m in all_msgs))

        # surface_unread_notices writes strictly to stderr (never stdout) and includes IDs
        out_buf, err_buf = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            n_surf = surface_unread_notices(self.cfg, "a")
        self.assertGreaterEqual(n_surf, 1)
        self.assertEqual(out_buf.getvalue(), "")
        self.assertIn(rec2["id"], err_buf.getvalue())

        # Multi-threaded concurrent post + ack loses ZERO newly posted messages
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

        # Torn final JSONL line does not swallow the next appended valid record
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

        # Editing aggressiveness in fleet.config.json is reloaded live by LocalBackend._budget()
        self.assertEqual(b_local._budget().aggressiveness, "balanced")
        cfg_data = json.loads(self.cfg_path.read_text(encoding="utf-8"))
        cfg_data["aggressiveness"] = "quiet"
        self.cfg_path.write_text(json.dumps(cfg_data), encoding="utf-8")
        os.utime(self.cfg_path, (time.time() + 2, time.time() + 2))
        self.assertEqual(b_local._budget().aggressiveness, "quiet")

        # Load via __name__ to avoid double-importing tests.test_fleet:
        # Custom plugins are refused by default in untrusted workspaces and succeed with allow_plugins=True
        self.cfg.data["backend"] = {"provider": f"{__name__}:_DummyRemoteBackend", "options": {"x": 1}}
        with self.assertRaises(PermissionError):
            load_backend(self.cfg)
        b_custom = load_backend(self.cfg, allow_plugins=True)
        self.assertEqual(b_custom.name, "dummy-remote")
        self.assertEqual(b_custom.options, {"x": 1})

        self.cfg.data["backend"] = {"provider": "nonexistent_mod_xyz:NoSuchClass"}
        with self.assertRaises(PermissionError):
            load_backend(self.cfg)
        with self.assertRaises(Exception):
            load_backend(self.cfg, allow_plugins=True)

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

    # ---------- Core engine & CLI regression tests ----------

    def test_config_save_load_nan_bak_and_reload_resilience(self) -> None:
        """NaN rejection, .json.bak preservation, schema-invalid load, and reload_if_changed."""
        bak_path = self.cfg_path.with_suffix(".json.bak")

        # Establish a valid .json.bak by saving twice
        self.cfg.data["aggressiveness"] = "quiet"
        self.cfg.save()
        self.assertTrue(bak_path.is_file())
        good_bak_bytes = bak_path.read_bytes()
        good_cfg_bytes = self.cfg_path.read_bytes()

        # 1. save() rejects NaN / +Infinity / -Infinity (allow_nan=False) without clobbering disk files
        for bad_val in (float("nan"), float("inf"), float("-inf")):
            self.cfg.data["resources"]["ram_reserve_gb"] = bad_val
            with self.assertRaises(ValueError):
                self.cfg.save()
            self.assertEqual(self.cfg_path.read_bytes(), good_cfg_bytes)
            self.assertEqual(bak_path.read_bytes(), good_bak_bytes)
        self.cfg.data["resources"]["ram_reserve_gb"] = "auto"

        # 2. save() NEVER overwrites a valid .json.bak with corrupt/schema-invalid/non-dict/NaN bytes on disk
        for bad_disk in (
            b"{corrupt truncated json",
            b'["not", "a", "dict"]',
            b'{"schema_version": 2, "pools": 123}',
            b'{"schema_version": 2, "resources": {"ram_reserve_gb": NaN}}',
        ):
            self.cfg_path.write_bytes(bad_disk)
            self.cfg.save()
            self.assertEqual(bak_path.read_bytes(), good_bak_bytes)
            reloaded = json.loads(self.cfg_path.read_text(encoding="utf-8"))
            self.assertEqual(reloaded["aggressiveness"], "quiet")

        # 3. load() fails closed by default and recovers from valid .json.bak only with explicit opt-in
        self.cfg_path.write_text(json.dumps({"schema_version": 2, "pools": "not-a-list"}), encoding="utf-8")
        with self.assertRaises(ValueError):
            FleetConfig.load(explicit_path=self.cfg_path)
        recovered = FleetConfig.load(explicit_path=self.cfg_path, allow_backup_recovery=True)
        self.assertIn("recovered from", recovered.load_error)
        self.assertEqual(recovered.worker_names, ["a", "b", "c"])

        # 4. load() ignores non-dict .json.bak (raises ValueError when allow_corrupt=False, falls back when True)
        bak_path.write_text('["not", "a", "dict"]\n', encoding="utf-8")
        self.cfg_path.write_text(json.dumps({"schema_version": 2, "pools": 42}), encoding="utf-8")
        with self.assertRaises(ValueError):
            FleetConfig.load(explicit_path=self.cfg_path, allow_corrupt=False)
        fallback = FleetConfig.load(explicit_path=self.cfg_path, allow_corrupt=True)
        self.assertTrue(fallback.load_error)
        self.assertNotIn("recovered from", fallback.load_error)
        self.assertEqual(fallback.worker_names, ["a", "b", "c", "d"])

        # 5. reload_if_changed() reloads valid edits and ignores corrupt disk bytes
        bak_path.unlink(missing_ok=True)
        self.cfg.data["aggressiveness"] = "balanced"
        self.cfg.save()
        self.assertFalse(self.cfg.reload_if_changed())

        edited = json.loads(self.cfg_path.read_text(encoding="utf-8"))
        edited["aggressiveness"] = "max"
        edited["pools"] = [{"name": "default", "workers": 2, "worker_names": ["x", "y"]}]
        self.cfg_path.write_text(json.dumps(edited, indent=2) + "\n", encoding="utf-8")
        bump = time.time() + 5.0
        os.utime(self.cfg_path, (bump, bump))
        self.assertTrue(self.cfg.reload_if_changed())
        self.assertEqual(self.cfg.aggressiveness, "max")
        self.assertEqual(self.cfg.worker_names, ["x", "y"])

        for idx, corrupt in enumerate(
            (
                b"{broken",
                b"[1, 2, 3]",
                b'{"schema_version": 2, "pools": 99}',
                b'{"schema_version": 2, "resources": {"ram_reserve_gb": NaN}}',
            ),
            start=1,
        ):
            self.cfg_path.write_bytes(corrupt)
            t_c = bump + idx * 2.0
            os.utime(self.cfg_path, (t_c, t_c))
            self.assertFalse(self.cfg.reload_if_changed())
            self.assertEqual(self.cfg.aggressiveness, "max")
            self.assertEqual(self.cfg.worker_names, ["x", "y"])

        # Recovers cleanly on a subsequent valid write
        edited["aggressiveness"] = "quiet"
        self.cfg_path.write_text(json.dumps(edited, indent=2) + "\n", encoding="utf-8")
        os.utime(self.cfg_path, (bump + 20.0, bump + 20.0))
        self.assertTrue(self.cfg.reload_if_changed())
        self.assertEqual(self.cfg.aggressiveness, "quiet")

    def test_is_reserved_worker_id(self) -> None:
        """Reserved internal & submitter IDs are rejected while normal worker IDs are accepted."""
        for reserved in (
            "fleet",
            "overseer",
            "refresher",
            "daemon_ctl",
            "hygiene",
            "submitter",
            "submitter-2",
            "worker-overseer",
            "worker-hygiene",
            "solver-submitter",
            "FLEET",
            "HYGIENE",
            "SUBMITTER-3",
        ):
            self.assertTrue(is_reserved_worker_id(reserved), f"expected reserved: {reserved!r}")

        for allowed in ("a", "alpha", "worker-1", "solver-b", ""):
            self.assertFalse(is_reserved_worker_id(allowed), f"expected allowed: {allowed!r}")

    def test_ensure_tool_shims_quoting_cross_platform_and_no_create(self) -> None:
        """shlex.quote on $ + spaces, mocked darwin/linux/win32, create=False & custom shim_dir."""
        # 1. create=False never creates claims/.bin/
        self.assertFalse(self.cfg.paths.bin_dir.exists())
        self.assertIsNone(self.cfg.ensure_tool_shims(create=False))
        self.assertFalse(self.cfg.paths.bin_dir.exists())
        self.cfg.resolve_oma_env(self.cfg.paths.worker_fc("a"), create_shims=False)
        self.assertFalse(self.cfg.paths.bin_dir.exists())

        # 2. Custom shim_dir creates python3 shim pointing to real sys.executable without touching claims/.bin/
        custom_dir = self.ws / "custom_shims"
        self.assertEqual(self.cfg.ensure_tool_shims(shim_dir=custom_dir), custom_dir)
        self.assertFalse(self.cfg.paths.bin_dir.exists())
        py_shim = custom_dir / "python3"
        self.assertTrue(py_shim.is_file())
        expected_real_py = (
            Path(sys.executable).resolve().as_posix()
            if sys.platform == "win32"
            else str(Path(sys.executable).resolve())
        )
        self.assertIn(shlex.quote(expected_real_py), py_shim.read_text(encoding="utf-8"))

        # 3. Paths containing `$` and spaces are safely single-quoted via shlex.quote()
        weird_py = self.ws / "py $var with spaces" / "python3"
        weird_py.parent.mkdir(parents=True, exist_ok=True)
        weird_py.write_text("", encoding="utf-8")

        # Mocked win32
        win_dir = self.ws / "shims_win"
        with mock.patch("lts_fleet.config.sys.platform", "win32"), \
             mock.patch("lts_fleet.config.sys.executable", str(weird_py)):
            self.assertEqual(self.cfg.ensure_tool_shims(shim_dir=win_dir), win_dir)
        win_txt = (win_dir / "python3").read_text(encoding="utf-8")
        self.assertTrue(win_txt.startswith("#!/usr/bin/env bash\n"))
        self.assertIn("unset PYTHONHOME PYTHONPATH\n", win_txt)
        win_quoted = shlex.quote(weird_py.resolve().as_posix())
        self.assertIn(f'exec {win_quoted} -s -X utf8 "$@"', win_txt)
        self.assertTrue(win_quoted.startswith("'") and "$var" in win_quoted)

        # Mocked Linux
        lin_dir = self.ws / "shims_linux"
        with mock.patch("lts_fleet.config.sys.platform", "linux"), \
             mock.patch("lts_fleet.config.sys.executable", str(weird_py)):
            self.assertEqual(self.cfg.ensure_tool_shims(shim_dir=lin_dir), lin_dir)
        lin_txt = (lin_dir / "python3").read_text(encoding="utf-8")
        self.assertTrue(lin_txt.startswith("#!/bin/sh\n"))
        self.assertIn("unset PYTHONHOME PYTHONPATH\n", lin_txt)
        lin_quoted = shlex.quote(str(weird_py.resolve()))
        self.assertIn(f'exec {lin_quoted} -s -X utf8 "$@"', lin_txt)
        self.assertFalse((lin_dir / "timeout").exists())

        # Windows resolve_bash skips WSL WindowsApps/System32/Sysnative stubs
        git_cmd_stub = self.ws / "Git" / "cmd" / "git.exe"
        git_cmd_stub.parent.mkdir(parents=True, exist_ok=True)
        git_cmd_stub.write_text("", encoding="utf-8")
        git_bash_stub = self.ws / "Git" / "bin" / "bash.exe"
        git_bash_stub.parent.mkdir(parents=True, exist_ok=True)
        git_bash_stub.write_text("", encoding="utf-8")
        for wsl_stub in (
            str(self.ws / "Microsoft" / "WindowsApps" / "bash.EXE"),
            str(self.ws / "Windows" / "System32" / "bash.exe"),
            str(self.ws / "Windows" / "Sysnative" / "bash.exe"),
        ):
            with mock.patch("lts_fleet.config.sys.platform", "win32"), \
                 mock.patch("lts_fleet.config.shutil.which", return_value=wsl_stub), \
                 mock.patch.object(self.cfg, "tool_bin", return_value=str(git_cmd_stub)):
                resolved_b = self.cfg.resolve_bash()
                self.assertEqual(Path(resolved_b or "").resolve(), git_bash_stub.resolve())

        # Mocked macOS (darwin): missing timeout falls back to /opt/homebrew/bin/gtimeout
        mac_dir = self.ws / "shims_darwin_fallback"
        hb_gt = Path("/opt/homebrew/bin/gtimeout")
        orig_is_file = Path.is_file
        orig_access = os.access

        def _fake_is_file(p: Path) -> bool:
            if p == hb_gt:
                return True
            return orig_is_file(p)

        def _fake_access(p: object, mode: int, *a: object, **kw: object) -> bool:
            if Path(str(p)) == hb_gt:
                return True
            return orig_access(p, mode, *a, **kw)

        with mock.patch("lts_fleet.config.sys.platform", "darwin"), \
             mock.patch("lts_fleet.config.sys.executable", str(weird_py)), \
             mock.patch("lts_fleet.config.shutil.which", return_value=None), \
             mock.patch.object(Path, "is_file", _fake_is_file), \
             mock.patch("lts_fleet.config.os.access", side_effect=_fake_access):
            self.assertEqual(self.cfg.ensure_tool_shims(shim_dir=mac_dir), mac_dir)
        self.assertTrue((mac_dir / "python3").is_file())
        gt_txt = (mac_dir / "timeout").read_text(encoding="utf-8")
        self.assertTrue(gt_txt.startswith("#!/bin/sh\n"))
        self.assertIn(f'exec {shlex.quote(str(hb_gt))} "$@"', gt_txt)

        # Mocked darwin with shutil.which("gtimeout") returning /opt/homebrew/bin/gtimeout directly
        mac_dir2 = self.ws / "shims_darwin_which"
        with mock.patch("lts_fleet.config.sys.platform", "darwin"), \
             mock.patch("lts_fleet.config.sys.executable", str(weird_py)), \
             mock.patch(
                 "lts_fleet.config.shutil.which",
                 side_effect=lambda name: "/opt/homebrew/bin/gtimeout" if name == "gtimeout" else None,
             ):
            self.assertEqual(self.cfg.ensure_tool_shims(shim_dir=mac_dir2), mac_dir2)
        self.assertIn('exec /opt/homebrew/bin/gtimeout "$@"', (mac_dir2 / "timeout").read_text(encoding="utf-8"))
        self.assertFalse(self.cfg.paths.bin_dir.exists())

        # Once created in default bin_dir, create=False returns bin_dir cleanly
        self.assertEqual(self.cfg.ensure_tool_shims(create=True), self.cfg.paths.bin_dir)
        self.assertEqual(self.cfg.ensure_tool_shims(create=False), self.cfg.paths.bin_dir)

    def test_create_dir_link_metachars_and_rmtree_safe_junction_readonly(self) -> None:
        """Metacharacter dir links without cmd.exe injection, stale replacement, and safe rmtree."""
        meta_root = self.ws / "a&b^c%1"
        target1 = meta_root / "target1&^%1"
        target2 = meta_root / "target2&^%1"
        target_gone = meta_root / "target_gone&^%1"
        target1.mkdir(parents=True, exist_ok=True)
        target2.mkdir(parents=True, exist_ok=True)
        target_gone.mkdir(parents=True, exist_ok=True)
        (target1 / "m1.txt").write_text("one", encoding="utf-8")
        (target2 / "m2.txt").write_text("two", encoding="utf-8")
        link_path = meta_root / "link&^%1"

        seen_cmds: list[tuple[list[str], dict[str, object]]] = []
        real_run = subprocess.run

        def _spy_run(cmd: list[str], *args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
            seen_cmds.append((list(cmd), dict(kwargs)))
            return real_run(cmd, *args, **kwargs)

        with mock.patch("lts_fleet.setup_init.subprocess.run", side_effect=_spy_run):
            _create_dir_link(link_path, target1)
            self.assertTrue(is_link_or_junction(link_path))
            self.assertEqual(link_path.resolve(), target1.resolve())
            self.assertEqual((link_path / "m1.txt").read_text(encoding="utf-8"), "one")

            # Replace stale/mismatched junction target without deleting old target contents
            _create_dir_link(link_path, target2)
            self.assertTrue(is_link_or_junction(link_path))
            self.assertEqual(link_path.resolve(), target2.resolve())
            self.assertEqual((link_path / "m2.txt").read_text(encoding="utf-8"), "two")
            self.assertEqual((target1 / "m1.txt").read_text(encoding="utf-8"), "one")

            # Replace dangling junction cleanly
            _create_dir_link(link_path, target_gone)
            target_gone.rmdir()
            _create_dir_link(link_path, target2)
            self.assertEqual(link_path.resolve(), target2.resolve())

        if sys.platform == "win32":
            self.assertEqual(seen_cmds, [], "Win32 junction creation must not spawn subprocesses/PowerShell")

        # _rmtree_safe removes read-only .git packfiles and unlinks nested junction WITHOUT touching target
        outside_target = self.ws / "precious_target"
        (outside_target / "sub").mkdir(parents=True, exist_ok=True)
        keep_file = outside_target / "keep_me.txt"
        nested_keep = outside_target / "sub" / "nested.txt"
        keep_file.write_text("DO_NOT_DELETE", encoding="utf-8")
        nested_keep.write_text("STILL_HERE", encoding="utf-8")

        victim = self.ws / "rmtree_victim"
        pack_dir = victim / ".git" / "objects" / "pack"
        pack_dir.mkdir(parents=True, exist_ok=True)
        ro_pack = pack_dir / "pack-deadbeef.pack"
        ro_idx = pack_dir / "pack-deadbeef.idx"
        ro_pack.write_bytes(b"PACKDATA")
        ro_idx.write_bytes(b"IDXDATA")
        os.chmod(ro_pack, stat.S_IREAD)
        os.chmod(ro_idx, stat.S_IREAD)

        def _cleanup_ro() -> None:
            for p in (ro_pack, ro_idx):
                if p.exists():
                    try:
                        os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
                    except OSError:
                        pass
            if os.path.lexists(str(victim)):
                _rmtree_safe(victim)

        self.addCleanup(_cleanup_ro)

        nested_link = victim / "nested" / "deep" / "linked_pkgs"
        _create_dir_link(nested_link, outside_target)
        self.assertTrue(is_link_or_junction(nested_link))
        self.assertTrue((nested_link / "keep_me.txt").is_file())

        _rmtree_safe(victim)
        self.assertFalse(os.path.lexists(str(victim)))
        self.assertTrue(outside_target.is_dir())
        self.assertEqual(keep_file.read_text(encoding="utf-8"), "DO_NOT_DELETE")
        self.assertEqual(nested_keep.read_text(encoding="utf-8"), "STILL_HERE")

        # Direct _rmtree_safe on a top-level link also leaves target untouched
        top_link = self.ws / "top_junction"
        _create_dir_link(top_link, outside_target)
        _rmtree_safe(top_link)
        self.assertFalse(os.path.lexists(str(top_link)))
        self.assertEqual(keep_file.read_text(encoding="utf-8"), "DO_NOT_DELETE")

    def test_hardlink_or_copy_tree_reflink_always_before_hardlink(self) -> None:
        """_hardlink_or_copy_tree tries `cp -a --reflink=always` (never --reflink=auto) before `cp -al`."""
        src = self.ws / "src_packages"
        (src / "mathlib").mkdir(parents=True, exist_ok=True)
        (src / "mathlib" / "Demo.olean").write_bytes(b"OLEAN")

        # Case 1: --reflink=always fails (e.g. ext4), falls back cleanly to `cp -al`
        dst1 = self.ws / "dst_packages_ext4"
        calls1: list[list[str]] = []

        def _fake_cp_fallback(cmd: list[str], **_kwargs: object) -> int:
            calls1.append(list(cmd))
            if "--reflink=always" in cmd:
                return 1
            if "-al" in cmd:
                shutil.copytree(Path(cmd[-2]), Path(cmd[-1]))
                return 0
            return 1

        with mock.patch("lts_fleet.setup_init.sys.platform", "linux"), \
             mock.patch("lts_fleet.setup_init.shutil.which", return_value="/bin/cp"), \
             mock.patch("lts_fleet.setup_init._run_maybe_streamed", side_effect=_fake_cp_fallback):
            _hardlink_or_copy_tree(src, dst1, stamp="stamp-v1")

        self.assertEqual(len(calls1), 2)
        self.assertEqual(calls1[0][:3], ["cp", "-a", "--reflink=always"])
        self.assertEqual(calls1[1][:2], ["cp", "-al"])
        for c in calls1:
            self.assertNotIn("--reflink=auto", c)
        self.assertEqual((dst1 / "mathlib" / "Demo.olean").read_bytes(), b"OLEAN")
        self.assertEqual((dst1 / ".lts_packages_stamp").read_text(encoding="utf-8").strip(), "stamp-v1")

        # Case 2: --reflink=always succeeds (btrfs/xfs) -> stops without invoking `cp -al`
        dst2 = self.ws / "dst_packages_cow"
        calls2: list[list[str]] = []

        def _fake_cp_cow(cmd: list[str], **_kwargs: object) -> int:
            calls2.append(list(cmd))
            shutil.copytree(Path(cmd[-2]), Path(cmd[-1]))
            return 0

        with mock.patch("lts_fleet.setup_init.sys.platform", "linux"), \
             mock.patch("lts_fleet.setup_init.shutil.which", return_value="/bin/cp"), \
             mock.patch("lts_fleet.setup_init._run_maybe_streamed", side_effect=_fake_cp_cow):
            _hardlink_or_copy_tree(src, dst2, stamp="stamp-v2")

        self.assertEqual(len(calls2), 1)
        self.assertEqual(calls2[0][:3], ["cp", "-a", "--reflink=always"])
        self.assertEqual((dst2 / "mathlib" / "Demo.olean").read_bytes(), b"OLEAN")

    def test_daemon_ctl_expected_flags_and_spawn_detached_env(self) -> None:
        """expected_daemons forwards -X utf8 & isolation flags, includes hygiene, and _spawn_detached sanitizes env."""
        with mock.patch(
            "lts_fleet.daemon_ctl.sys.flags",
            types.SimpleNamespace(isolated=0, no_user_site=1, safe_path=1),
        ):
            specs = expected_daemons(self.cfg)
        self.assertEqual([sp.name for sp in specs], ["refresher", "submitter", "hygiene"])
        for sp in specs:
            self.assertEqual(sp.cmd[:7], [sys.executable, "-s", "-P", "-X", "utf8", "-m", "lts_fleet"])

        hyg_only = expected_daemons(self.cfg, only="hygiene")
        self.assertEqual(len(hyg_only), 1)
        self.assertEqual(hyg_only[0].name, "hygiene")
        self.assertEqual(hyg_only[0].kind, "hygiene")
        self.assertEqual(hyg_only[0].cmd[-3:], ["--config", str(self.cfg.config_path), "hygiene"])
        self.assertEqual(hyg_only[0].record_path, self.cfg.paths.daemons_dir / "hygiene.json")
        self.assertEqual(hyg_only[0].log_path, self.cfg.paths.daemon_logs_dir / "hygiene.log")

        self.cfg.data["hygiene"]["enabled"] = False
        try:
            self.assertEqual([sp.name for sp in expected_daemons(self.cfg)], ["refresher", "submitter"])
            self.assertEqual(expected_daemons(self.cfg, only="hygiene"), [])
        finally:
            self.cfg.data["hygiene"]["enabled"] = True

        with mock.patch(
            "lts_fleet.daemon_ctl.sys.flags",
            types.SimpleNamespace(isolated=1, no_user_site=1, safe_path=1),
        ):
            specs_iso = expected_daemons(self.cfg)
        self.assertEqual([sp.name for sp in specs_iso], ["refresher", "submitter", "hygiene"])
        for sp in specs_iso:
            self.assertEqual(sp.cmd[:6], [sys.executable, "-I", "-X", "utf8", "-m", "lts_fleet"])
            self.assertNotIn("-s", sp.cmd[:6])
            self.assertNotIn("-P", sp.cmd[:6])

        with mock.patch(
            "lts_fleet.daemon_ctl.sys.flags",
            types.SimpleNamespace(isolated=0, no_user_site=0, safe_path=0),
        ):
            specs_plain = expected_daemons(self.cfg)
        self.assertEqual([sp.name for sp in specs_plain], ["refresher", "submitter", "hygiene"])
        for sp in specs_plain:
            self.assertEqual(sp.cmd[:5], [sys.executable, "-X", "utf8", "-m", "lts_fleet"])

        # _spawn_detached sets PYTHONUTF8=1, PYTHONIOENCODING=utf-8:replace, PYTHONPATH, strips LTS_AGGRESSIVENESS & OMA_GITHUB_HANDLE
        from lts_fleet import __version__ as lts_version, daemon_ctl as _daemon_ctl_mod

        expected_pkg_root = str(Path(_daemon_ctl_mod.__file__).resolve().parent.parent)
        env_out = self.ws / "spawned_env.json"
        dump_script = self.ws / "dump_env.py"
        dump_script.write_text(
            "import json, os, pathlib, sys\n"
            "keys = ('PYTHONUNBUFFERED', 'PYTHONUTF8', 'PYTHONIOENCODING', 'PYTHONPATH', 'LTS_AGGRESSIVENESS', 'OMA_GITHUB_HANDLE')\n"
            "pathlib.Path(sys.argv[1]).write_text(\n"
            "    json.dumps({k: os.environ.get(k) for k in keys}), encoding='utf-8'\n"
            ")\n",
            encoding="utf-8",
        )
        log_path = self.cfg.paths.daemon_logs_dir / "test_spawn.log"
        with mock.patch.dict(
            os.environ,
            {"LTS_AGGRESSIVENESS": "max", "OMA_GITHUB_HANDLE": "shell-override"},
        ):
            proc = _spawn_detached(
                [sys.executable, str(dump_script), str(env_out)],
                cwd=self.ws,
                log_path=log_path,
            )
            with proc:
                rc = proc.wait(timeout=10)
        self.assertEqual(rc, 0)
        captured = json.loads(env_out.read_text(encoding="utf-8"))
        self.assertEqual(captured["PYTHONUNBUFFERED"], "1")
        self.assertEqual(captured["PYTHONUTF8"], "1")
        self.assertEqual(captured["PYTHONIOENCODING"], "utf-8:replace")
        pp_entries = [p for p in (captured["PYTHONPATH"] or "").split(os.pathsep) if p]
        self.assertIn(
            os.path.normcase(os.path.abspath(expected_pkg_root)),
            [os.path.normcase(os.path.abspath(p)) for p in pp_entries],
        )
        self.assertIsNone(captured["LTS_AGGRESSIVENESS"])
        self.assertIsNone(captured["OMA_GITHUB_HANDLE"])

        # Detached `-m lts_fleet --version` succeeds from external workspace cwd (source-tree launch)
        ver_log = self.cfg.paths.daemon_logs_dir / "test_spawn_version.log"
        ver_proc = _spawn_detached(
            [sys.executable, "-X", "utf8", "-m", "lts_fleet", "--version"],
            cwd=self.ws,
            log_path=ver_log,
        )
        with ver_proc:
            ver_rc = ver_proc.wait(timeout=10)
        self.assertEqual(ver_rc, 0, ver_log.read_text(encoding="utf-8", errors="replace"))
        self.assertIn(lts_version, ver_log.read_text(encoding="utf-8", errors="replace"))

    def test_cli_overseer_prune_validation(self) -> None:
        """prune-artifacts rejects --worker with exit 2; prune-scratch/artifacts reject non-finite --hours."""
        out1, err1 = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out1), contextlib.redirect_stderr(err1):
            rc1 = cli_main(
                ["--config", str(self.cfg_path), "overseer", "prune-artifacts", "--hours", "1", "--worker", "a", "--dry-run"]
            )
        self.assertEqual(rc1, 2)
        self.assertEqual(out1.getvalue(), "")
        self.assertIn("--worker", err1.getvalue())
        self.assertIn("prune-scratch", err1.getvalue())

        out2, err2 = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out2), contextlib.redirect_stderr(err2):
            rc2 = cli_main(["--config", str(self.cfg_path), "overseer", "prune-scratch", "--hours", "nan"])
        self.assertEqual(rc2, 2)
        self.assertIn("--hours", err2.getvalue())

        out3, err3 = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out3), contextlib.redirect_stderr(err3):
            rc3 = cli_main(["--config", str(self.cfg_path), "overseer", "prune-artifacts", "--hours", "inf"])
        self.assertEqual(rc3, 2)
        self.assertIn("--hours", err3.getvalue())

        with self.assertRaises(ValueError):
            prune_scratch(self.cfg, older_than_hours=float("nan"))
        with self.assertRaises(ValueError):
            prune_merged_artifacts(self.cfg, older_than_hours=float("inf"))

    def test_post_inbox_nudge_argv_runs_with_workspace_cwd(self) -> None:
        """post_inbox_message executes overseer.nudge_command_argv with cwd=cfg.paths.root."""
        hooks_dir = self.ws / "hooks"
        hooks_dir.mkdir(parents=True, exist_ok=True)
        rel_script = hooks_dir / "rel_nudge.py"
        rel_script.write_text(
            "import json, os, pathlib\n"
            "pathlib.Path('nudge_cwd_out.json').write_text(\n"
            "    json.dumps({\n"
            "        'cwd': os.getcwd(),\n"
            "        'w': os.environ.get('LTS_WORKER'),\n"
            "        'm': os.environ.get('LTS_MESSAGE'),\n"
            "        'trusted_roots': os.environ.get('LTS_FLEET_TRUSTED_PLUGIN_ROOTS'),\n"
            "    }),\n"
            "    encoding='utf-8',\n"
            ")\n",
            encoding="utf-8",
        )
        self.cfg.data["overseer"]["nudge_command_argv"] = [sys.executable, "hooks/rel_nudge.py"]

        other_tmp = tempfile.TemporaryDirectory()
        self.addCleanup(other_tmp.cleanup)
        orig_cwd = os.getcwd()
        os.chdir(other_tmp.name)
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                untrusted_rec = post_inbox_message(self.cfg, "a", "untrusted cwd test", severity="warn")
            self.assertEqual(untrusted_rec.get("nudge_hook_skipped"), "untrusted_workspace")
            self.assertFalse((self.ws / "nudge_cwd_out.json").exists())
            with mock.patch.dict(os.environ, {"LTS_FLEET_ALLOW_PLUGINS": "1"}), \
                 contextlib.redirect_stderr(io.StringIO()):
                legacy_rec = post_inbox_message(self.cfg, "a", "legacy bypass cwd test", severity="warn")
            self.assertEqual(legacy_rec.get("nudge_hook_skipped"), "untrusted_workspace")
            self.assertFalse((self.ws / "nudge_cwd_out.json").exists())
            with mock.patch.dict(os.environ, {"LTS_FLEET_TRUSTED_PLUGIN_ROOTS": str(self.cfg.paths.root)}):
                post_inbox_message(self.cfg, "a", "workspace cwd test", severity="warn")
        finally:
            os.chdir(orig_cwd)

        ws_out = self.ws / "nudge_cwd_out.json"
        self.assertTrue(ws_out.is_file())
        self.assertFalse((Path(other_tmp.name) / "nudge_cwd_out.json").exists())
        captured = json.loads(ws_out.read_text(encoding="utf-8"))
        self.assertEqual(Path(captured["cwd"]).resolve(), self.cfg.paths.root.resolve())
        self.assertEqual(captured["w"], "a")
        self.assertEqual(captured["m"], "workspace cwd test")
        self.assertIsNone(captured["trusted_roots"])
        ev_kinds = [e.get("kind") for e in read_events(self.cfg)]
        self.assertNotIn("nudge_hook_fail", ev_kinds)

    # ---------- v0.4.0 core module unit tests ----------

    def test_schema_v2_pools_normalization_and_legacy_rejection(self) -> None:
        """Schema v2 multi-pool auto-labeling, uniqueness, reserved IDs, validation, >64 cap, and legacy v1 rejection."""
        multi_cfg = FleetConfig(
            {
                "schema_version": 2,
                "github_handle": "testuser",
                "workspace_dir": str(self.ws),
                "pools": [
                    {
                        "name": "fast",
                        "harness": "antigravity",
                        "workers": 2,
                        "tier": "roots_and_leaves",
                    },
                    {
                        "name": "deep",
                        "harness": "claude-code",
                        "workers": 2,
                        "worker_names": ["b", "solver-custom1"],
                        "tier": "deep_and_rescue",
                        "on_quota_hit": "pause_pool",
                    },
                    {
                        "name": "rescue",
                        "harness": "codex",
                        "workers": 2,
                        "tier": "rescue_only",
                        "on_quota_hit": "cooldown_and_shift",
                    },
                ],
                "submission": {"submitters": 2},
            },
            self.ws / "multi.config.json",
        )
        # Auto-assigned labels skip explicitly claimed 'b' across pools
        self.assertEqual(multi_cfg.pools[0]["worker_names"], ["a", "c"])
        self.assertEqual(multi_cfg.pools[1]["worker_names"], ["b", "custom1"])
        self.assertEqual(multi_cfg.pools[2]["worker_names"], ["d", "e"])
        self.assertEqual(multi_cfg.worker_names, ["a", "c", "b", "custom1", "d", "e"])
        self.assertEqual(multi_cfg.worker_count, 6)
        self.assertEqual(multi_cfg.worker_pool("custom1")["name"], "deep")
        self.assertEqual(multi_cfg.worker_tier("custom1"), "deep_and_rescue")
        self.assertEqual(multi_cfg.worker_harness("d"), "codex")
        self.assertEqual(multi_cfg.active_harnesses(), ["antigravity", "claude-code", "codex"])
        self.assertEqual(multi_cfg.submitter_count, 2)
        self.assertEqual(multi_cfg.submitter_names, ["submitter", "submitter-2"])

        # set_single_pool_workers cleanly replaces/resizes single pool
        multi_cfg.set_single_pool_workers(2, names=["w1", "w2"], harness="gemini-cli", tier="roots_and_leaves")
        self.assertEqual(len(multi_cfg.pools), 1)
        self.assertEqual(multi_cfg.worker_names, ["w1", "w2"])
        self.assertEqual(multi_cfg.worker_harness("w1"), "gemini-cli")
        self.assertEqual(multi_cfg.worker_tier("w2"), "roots_and_leaves")

        # Unique worker enforcement across pools (including normalized solver- prefix collisions) & duplicate pool names
        with self.assertRaises(ValueError):
            normalize_pools(
                [
                    {"name": "p1", "workers": 1, "worker_names": ["alpha"]},
                    {"name": "p2", "workers": 1, "worker_names": ["solver-alpha"]},
                ]
            )
        with self.assertRaises(ValueError):
            normalize_pools(
                [
                    {"name": "dup", "workers": 1},
                    {"name": "dup", "workers": 1},
                ]
            )
        with self.assertRaises(ValueError):
            normalize_pools([{"name": "mismatch", "workers": 3, "worker_names": ["a", "b"]}])

        # Reserved worker IDs rejected in pools
        for bad_id in ("hygiene", "fleet", "submitter", "worker-hygiene", "submitter-2"):
            with self.assertRaises(ValueError, msg=f"expected reserved rejection for {bad_id!r}"):
                normalize_pools([{"name": "p1", "workers": 1, "worker_names": [bad_id]}])

        # Invalid harness, tier, quota policy, submitter count, and schema_version rejected
        with self.assertRaises(ValueError):
            normalize_pools([{"name": "p1", "harness": "unknown-harness", "workers": 1}])
        with self.assertRaises(ValueError):
            normalize_pools([{"name": "p1", "tier": "invalid_tier", "workers": 1}])
        with self.assertRaises(ValueError):
            normalize_pools([{"name": "p1", "on_quota_hit": "ignore_quota", "workers": 1}])
        from lts_fleet.config import MAX_SUBMITTERS

        with self.assertRaises(ValueError):
            FleetConfig({"schema_version": 2, "submission": {"submitters": MAX_SUBMITTERS + 1}}, self.ws / "bad_sub.json")
        ok_16 = FleetConfig({"schema_version": 2, "submission": {"submitters": 16}}, self.ws / "ok_sub_16.json")
        self.assertEqual(ok_16.submitter_count, 16)
        ok_max = FleetConfig({"schema_version": 2, "submission": {"submitters": MAX_SUBMITTERS}}, self.ws / "ok_sub_max.json")
        self.assertEqual(ok_max.submitter_count, MAX_SUBMITTERS)
        with self.assertRaises(ValueError):
            FleetConfig({"schema_version": 2, "submission": {"submitters": True}}, self.ws / "bad_sub_b.json")
        with self.assertRaises(ValueError):
            FleetConfig({"schema_version": 2, "submission": {"submitters": "bogus"}}, self.ws / "bad_sub_s.json")

        # submission.submitters = "auto" scales continuously by worker count & capacity
        self.assertEqual(MAX_SUBMITTERS, MAX_WORKERS)
        for workers, exp_bounds in (
            (1, (1, 1)),
            (4, (1, 4)),
            (8, (2, 8)),
            (12, (3, 12)),
            (24, (6, 24)),
            (48, (12, 48)),
            (64, (16, 64)),
        ):
            auto_cfg = FleetConfig(
                {
                    "schema_version": 2,
                    "pools": [{"name": "default", "workers": workers}],
                    "backend": {"provider": "ssh"},
                    "submission": {"submitters": "auto"},
                },
                self.ws / f"auto_ssh_{workers}.json",
            )
            self.assertEqual(auto_cfg.submitter_auto_bounds, exp_bounds)
            self.assertEqual(auto_cfg.submitter_count, exp_bounds[0])

        capped_cfg = FleetConfig(
            {
                "schema_version": 2,
                "pools": [{"name": "default", "workers": 48}],
                "backend": {"provider": "ssh", "options": {"max_slots": 10}},
                "submission": {"submitters": "auto"},
            },
            self.ws / "auto_ssh_capped.json",
        )
        self.assertEqual(capped_cfg.submitter_auto_bounds, (10, 10))

        # Local backend derives bounds from local compile slots with no hardcoded cap of 4
        fake_budget = mock.Mock(max_concurrent_compiles=10)
        with mock.patch("lts_fleet.resources.compute_budget", return_value=fake_budget):
            loc_cfg = FleetConfig(
                {
                    "schema_version": 2,
                    "pools": [{"name": "default", "workers": 24}],
                    "backend": {"provider": "local"},
                    "submission": {"submitters": "auto"},
                },
                self.ws / "auto_local_24.json",
            )
            self.assertEqual(loc_cfg.submitter_auto_bounds, (4, 10))
        with self.assertRaises(ValueError):
            FleetConfig({"schema_version": 1, "pools": [{"name": "default", "workers": 1}]}, self.ws / "bad_sv.json")

        # >64 total workers rejected across single or multiple pools; exactly 64 accepted
        max_pools = normalize_pools([{"name": "p1", "workers": 32}, {"name": "p2", "workers": 32}])
        all_64 = [w for p in max_pools for w in p["worker_names"]]
        self.assertEqual(len(all_64), MAX_WORKERS)
        self.assertEqual(len(set(all_64)), MAX_WORKERS)
        self.assertEqual(all_64[25], "z")
        self.assertEqual(all_64[26], "aa")

        with self.assertRaises(ValueError):
            normalize_pools([{"name": "too_big", "workers": MAX_WORKERS + 1}])
        with self.assertRaises(ValueError):
            normalize_pools([{"name": "p1", "workers": 33}, {"name": "p2", "workers": 32}])

        # Legacy v1 top-level keys rejected explicitly
        for legacy_payload in (
            {"worker_count": 3},
            {"worker_names": ["a", "b"]},
            {"submitter_count": 1},
            {"worker_count": 2, "worker_names": ["a", "b"], "submitter_count": 1},
        ):
            with self.assertRaises(ValueError, msg=f"expected legacy rejection for {legacy_payload!r}") as ctx:
                FleetConfig(legacy_payload, self.ws / "legacy.config.json")
            self.assertIn("Legacy v1", str(ctx.exception))

    def test_claims_v2_transient_skip_dead_tree_blocked_external_and_cooldowns(self) -> None:
        """Transient skip guard, dead-tree propagation, SIBLING_SKIPPED warning, BLOCKED_EXTERNAL, and cooldowns."""
        # 1. Transient skip rejection (HTTP 429, rc=0, custom pattern) vs math-backed erdos-502 & allow_transient=True
        self.cfg.data["overseer"]["transient_skip_reason_patterns"] = [r"\bcustom_infra_blip\b"]
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertFalse(add_fleet_skip(self.cfg, "mo-t429", "a", "HTTP 429 rate limited"))
            self.assertFalse(add_fleet_skip(self.cfg, "mo-trc0", "a", "launcher exited with rc=0"))
            self.assertFalse(add_fleet_skip(self.cfg, "mo-tcust", "a", "hit custom_infra_blip on remote"))
            self.assertFalse(add_fleet_skip(self.cfg, "mo-t502", "a", "upstream gateway 502 error"))
        for pid in ("mo-t429", "mo-trc0", "mo-tcust", "mo-t502"):
            self.assertIsNone(find_fleet_skip(self.cfg, pid))

        # erdos-502 does not trip the 502 pattern and succeeds with an objective defect reason
        self.assertIsNone(match_transient_skip_reason(self.cfg, "erdos-502 false counterexample n=2"))
        self.assertTrue(add_fleet_skip(self.cfg, "erdos-502", "a", "erdos-502 false counterexample n=2"))
        self.assertIsNotNone(find_fleet_skip(self.cfg, "erdos-502"))

        # steps_paused / not_handed_out transient rejections (including non-math "open" phrasing)
        for sp_reason in (
            "Desk steps_paused at 14:41 UTC during solved-step renewal.",
            "Desk steps_paused; H2 open and unblocked.",
            "steps_paused: only unsplit roots are open",
            "Desk returned not_handed_out for split root.",
        ):
            self.assertIsNotNone(match_transient_skip_reason(self.cfg, sp_reason), sp_reason)
        # Concrete objective defect that incidentally mentions steps_paused is still allowed
        self.assertIsNone(
            match_transient_skip_reason(self.cfg, "Desk steps_paused. False counterexample at n=7.")
        )

        # Explicit allow_transient=True permits recording a transient reason when operator insists
        self.assertTrue(
            add_fleet_skip(self.cfg, "mo-override-429", "a", "HTTP 429 manual bypass", allow_transient=True)
        )
        self.assertIsNotNone(find_fleet_skip(self.cfg, "mo-override-429"))

        # 2. Objective dead-tree sibling & descendant propagation (Foo.R1.H1 -> Foo.R1.H2 and Foo.R1.H2.R1.H1)
        self.assertTrue(add_fleet_skip(self.cfg, "Foo.R1.H1", "a", "dead tree: sibling H1 is false counterexample n=2"))
        self.assertIsNotNone(find_fleet_skip(self.cfg, "Foo.R1.H2"))
        self.assertIsNotNone(find_fleet_skip(self.cfg, "Foo.R1.H2.R1.H1"))
        self.assertIsNotNone(find_fleet_skip(self.cfg, "Foo.R1"))
        self.assertIsNone(find_fleet_skip(self.cfg, "Foo.R2.H1"))
        self.assertIsNone(find_fleet_skip(self.cfg, "Foo"))

        r_sib = claim_problem(self.cfg, "b", "Foo.R1.H2", skip_remote_check=True)
        self.assertFalse(r_sib.ok)
        self.assertEqual(r_sib.exit_code, RC_SKIP_LISTED)
        self.assertIn("Foo.R1.H1", r_sib.message)

        r_desc = claim_problem(self.cfg, "b", "Foo.R1.H2.R1.H1", skip_remote_check=True)
        self.assertFalse(r_desc.ok)
        self.assertEqual(r_desc.exit_code, RC_SKIP_LISTED)

        # 3. Non-dead-tree sibling skip emits non-blocking WARN (SIBLING_SKIPPED) on claim_problem
        self.assertTrue(add_fleet_skip(self.cfg, "Bar.R1.H1", "a", "OOM on kernel verify"))
        self.assertIsNone(find_fleet_skip(self.cfg, "Bar.R1.H2"))
        self.assertEqual([s["problem"] for s in find_skipped_siblings(self.cfg, "Bar.R1.H2")], ["Bar.R1.H1"])
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            r_warn = claim_problem(self.cfg, "b", "Bar.R1.H2", skip_remote_check=True)
        self.assertTrue(r_warn.ok)
        self.assertEqual(r_warn.exit_code, RC_OK)
        self.assertIn("WARN (SIBLING_SKIPPED)", err_buf.getvalue())
        self.assertIn("Bar.R1.H1", err_buf.getvalue())
        release_problem(self.cfg, "b", "Bar.R1.H2")

        # 4. block_external / unblock_external / halt_state blocking claims with RC_PAUSED
        self.assertEqual(
            halt_state(self.cfg),
            {
                "paused": False,
                "pause_reason": "",
                "blocked_external": False,
                "blocked_reason": "",
                "project_paused": False,
            },
        )
        blk_flag = block_external(self.cfg, "upstream outage\ndetails line", worker="overseer")
        self.assertTrue(blk_flag.is_file())
        self.assertEqual(read_external_blocker(self.cfg), "upstream outage details line")
        hs = halt_state(self.cfg)
        self.assertFalse(hs["paused"])
        self.assertTrue(hs["blocked_external"])
        self.assertEqual(hs["blocked_reason"], "upstream outage details line")
        self.assertIn("BLOCKED_EXTERNAL.flag", is_paused(self.cfg) or "")

        r_blk = claim_problem(self.cfg, "a", "mo-ext-1", skip_remote_check=True)
        self.assertFalse(r_blk.ok)
        self.assertEqual(r_blk.exit_code, RC_PAUSED)
        self.assertIn("BLOCKED_EXTERNAL", r_blk.message)

        self.assertTrue(unblock_external(self.cfg, worker="overseer"))
        self.assertFalse(unblock_external(self.cfg, worker="overseer"))
        self.assertFalse(halt_state(self.cfg)["blocked_external"])
        self.assertTrue(claim_problem(self.cfg, "a", "mo-ext-1", skip_remote_check=True).ok)

        # 5. set_worker_cooldown / get_active_cooldowns / clear_worker_cooldown release locks while preserving .lean drafts
        draft_proof = self.cfg.paths.worker_oma("a") / "proofs" / "mo-ext-1.lean"
        draft_scratch = self.cfg.paths.worker_scratch("a") / "partial_attempt.lean"
        draft_proof.write_text("theorem OMA.solution : True := by sorry\n", encoding="utf-8")
        draft_scratch.write_text("-- keep partial draft\n", encoding="utf-8")

        cd = set_worker_cooldown(self.cfg, worker="a", seconds=1800, reason="quota_exhausted", release_locks=True)
        self.assertEqual(cd["released_locks"], ["mo-ext-1"])
        self.assertFalse((self.cfg.paths.claims_dir / "mo-ext-1.lock").exists())
        self.assertTrue(draft_proof.is_file())
        self.assertEqual(draft_proof.read_text(encoding="utf-8"), "theorem OMA.solution : True := by sorry\n")
        self.assertTrue(draft_scratch.is_file())
        self.assertEqual(draft_scratch.read_text(encoding="utf-8"), "-- keep partial draft\n")

        self.assertIsNotNone(is_worker_cooling_down(self.cfg, "a"))
        self.assertIsNone(is_worker_cooling_down(self.cfg, "b"))
        active_cd = get_active_cooldowns(self.cfg)
        self.assertIn("a", active_cd["workers"])
        self.assertEqual(active_cd["cooling_worker_ids"], ["a"])

        # Expired cooldown is pruned cleanly on demand
        set_worker_cooldown(self.cfg, worker="c", seconds=-10, reason="already_done", release_locks=False)
        pruned_cd = get_active_cooldowns(self.cfg, prune_expired=True)
        self.assertEqual(pruned_cd["expired_cleared"], 1)
        self.assertNotIn("c", pruned_cd["workers"])

        self.assertEqual(clear_worker_cooldown(self.cfg, worker="a"), 1)
        self.assertEqual(clear_worker_cooldown(self.cfg, worker="a"), 0)
        self.assertIsNone(is_worker_cooling_down(self.cfg, "a"))
        self.assertEqual(get_active_cooldowns(self.cfg)["cooling_worker_ids"], [])

    def test_rescue_partial_work_lifecycle_and_progress_gate(self) -> None:
        """Partial Lean analysis, rescue bundle progress/size gates, priority sorting, claim, resolve, and prune."""
        # 1. analyze_partial_lean strips line/nested comments and strings accurately
        rich_lean = (
            "-- sorry admit theorem fake_line : True := by sorry\n"
            "/- outer /- sorry admit lemma fake_nested : True := trivial -/ end outer -/\n"
            'def note := "sorry theorem fake_str"\n'
            "lemma h_one : 1 + 1 = 2 := rfl\n"
            "theorem h_two : True := trivial\n"
            "theorem OMA.solution : 2 + 2 = 4 := by\n"
            "  sorry\n"
        )
        an_rich = analyze_partial_lean(rich_lean)
        self.assertEqual(an_rich["total_theorems_lemmas"], 3)
        self.assertEqual(an_rich["proven_helper_count"], 2)
        self.assertEqual(an_rich["sorry_count"], 1)
        self.assertTrue(an_rich["has_meaningful_progress"])

        thin_lean = "theorem OMA.solution : True := by\n  sorry\n"
        an_thin = analyze_partial_lean(thin_lean)
        self.assertEqual(an_thin["total_theorems_lemmas"], 1)
        self.assertEqual(an_thin["proven_helper_count"], 0)
        self.assertEqual(an_thin["sorry_count"], 1)
        self.assertFalse(an_thin["has_meaningful_progress"])

        # 2. create_rescue_bundle rejects insufficient progress and >max_proof_bytes
        thin_p = self.cfg.paths.worker_oma("a") / "proofs" / "mo-thin.lean"
        thin_p.write_text(thin_lean, encoding="utf-8")
        r_thin = create_rescue_bundle(self.cfg, "a", "mo-thin", thin_p, "timeout")
        self.assertFalse(r_thin["ok"])
        self.assertEqual(r_thin["reason"], "insufficient_progress")
        self.assertIsNone(get_rescue_bundle(self.cfg, "mo-thin"))

        big_p = self.cfg.paths.worker_oma("a") / "proofs" / "mo-big.lean"
        big_p.write_text(rich_lean + ("-- pad\n" * 200), encoding="utf-8")
        orig_max = self.cfg.data["overseer"]["max_proof_bytes"]
        self.cfg.data["overseer"]["max_proof_bytes"] = 512
        try:
            r_big = create_rescue_bundle(self.cfg, "a", "mo-big", big_p)
        finally:
            self.cfg.data["overseer"]["max_proof_bytes"] = orig_max
        self.assertFalse(r_big["ok"])
        self.assertEqual(r_big["reason"], "exceeds_max_proof_bytes")

        # 3. Accept real progress for 3 bundles & verify list_rescue_bundles priority sorting
        p_low = self.cfg.paths.worker_oma("a") / "proofs" / "mo-r-low.lean"
        p_low.write_text(
            "lemma h1 : True := trivial\n"
            "theorem s1 : True := by sorry\n"
            "theorem s2 : True := by sorry\n"
            "theorem OMA.solution : True := by sorry\n",
            encoding="utf-8",
        )
        p_mid = self.cfg.paths.worker_oma("a") / "proofs" / "mo-r-mid.lean"
        p_mid.write_text(
            "lemma h1 : True := trivial\n"
            "lemma h2 : True := trivial\n"
            "theorem s1 : True := by sorry\n"
            "theorem OMA.solution : True := by sorry\n",
            encoding="utf-8",
        )
        p_top = self.cfg.paths.worker_oma("a") / "proofs" / "mo-r-top.lean"
        p_top.write_text(rich_lean, encoding="utf-8")

        r_low = create_rescue_bundle(self.cfg, "a", "mo-r-low", p_low, ["err1"])
        r_mid = create_rescue_bundle(self.cfg, "a", "mo-r-mid", p_mid, ["err2"])
        r_top = create_rescue_bundle(self.cfg, "a", "mo-r-top", p_top, [f"line-{i}" for i in range(60)])
        self.assertTrue(r_low["ok"] and r_mid["ok"] and r_top["ok"])
        self.assertEqual(len(r_top["bundle"]["diagnostics"].splitlines()), 40)

        # Re-creating increments attempts count
        r_top2 = create_rescue_bundle(self.cfg, "a", "mo-r-top", p_top, "retry timeout")
        self.assertTrue(r_top2["ok"])
        self.assertEqual(r_top2["bundle"]["attempts"], 2)

        ordered = list_rescue_bundles(self.cfg)
        self.assertEqual([b["problem_id"] for b in ordered], ["mo-r-top", "mo-r-mid", "mo-r-low"])

        # 4. claim_rescue_bundle
        claimed = claim_rescue_bundle(self.cfg, "b", "mo-r-top")
        self.assertIsNotNone(claimed)
        assert claimed is not None
        self.assertEqual(claimed["status"], "claimed")
        self.assertEqual(claimed["claimed_by"], "b")
        self.assertTrue(Path(claimed["lean_path"]).is_file())
        self.assertEqual([b["problem_id"] for b in list_rescue_bundles(self.cfg)], ["mo-r-mid", "mo-r-low"])
        self.assertIn("mo-r-top", [b["problem_id"] for b in list_rescue_bundles(self.cfg, include_claimed=True)])

        # 5. resolve_rescue_bundle marks solved and unlinks .lean artifact
        self.assertTrue(resolve_rescue_bundle(self.cfg, "mo-r-top", status="solved", worker="b"))
        self.assertFalse(Path(claimed["lean_path"]).exists())
        self.assertIsNone(get_rescue_bundle(self.cfg, "mo-r-top"))
        self.assertIsNone(claim_rescue_bundle(self.cfg, "c", "mo-r-top"))
        closed_list = list_rescue_bundles(self.cfg, include_closed=True)
        resolved_meta = next(b for b in closed_list if b["problem_id"] == "mo-r-top")
        self.assertEqual(resolved_meta["status"], "solved")
        with self.assertRaises(ValueError):
            resolve_rescue_bundle(self.cfg, "mo-r-mid", status="invalid")

        # 6. prune_stale_rescues removes aged .json/.lean pairs while preserving fresh ones
        low_json = self.cfg.paths.rescue_dir / "mo-r-low.json"
        low_lean = self.cfg.paths.rescue_dir / "mo-r-low.lean"
        old_ts = time.time() - 100.0 * 3600.0
        low_meta = json.loads(low_json.read_text(encoding="utf-8"))
        low_meta["created_epoch"] = old_ts
        low_json.write_text(json.dumps(low_meta, indent=2) + "\n", encoding="utf-8")
        os.utime(low_json, (old_ts, old_ts))
        os.utime(low_lean, (old_ts, old_ts))

        pruned = prune_stale_rescues(self.cfg, max_age_hours=72.0)
        self.assertEqual(pruned, 1)
        self.assertFalse(low_json.exists())
        self.assertFalse(low_lean.exists())
        self.assertIsNotNone(get_rescue_bundle(self.cfg, "mo-r-mid"))
        with self.assertRaises(ValueError):
            prune_stale_rescues(self.cfg, max_age_hours=0)

    def test_systematize_four_rung_ladder_and_rule_of_two(self) -> None:
        """Rule-of-Two repeat tracking, Rung 3/4 smoke_test enforcement, debt clearing, incomplete_fixes, and harvest."""
        # 1st nudge does NOT trigger unsystematized_repeats; 2nd nudge DOES (>= 2)
        rec1 = log_sys_nudge(self.cfg, "Transient Skip", "a", "do not skip on HTTP 429")
        self.assertEqual(rec1["category"], "transient_skip")
        self.assertEqual(rec1["rung"], 1)
        s1 = summarize_ledger(self.cfg)
        self.assertEqual(s1["total_nudges"], 1)
        self.assertEqual(s1["unsystematized_repeats"], [])

        log_sys_nudge(self.cfg, "transient_skip", "b", "skipped on 429 again")
        s2 = summarize_ledger(self.cfg)
        self.assertEqual(s2["total_nudges"], 2)
        self.assertEqual(len(s2["unsystematized_repeats"]), 1)
        self.assertEqual(s2["unsystematized_repeats"][0]["category"], "transient_skip")
        self.assertEqual(s2["unsystematized_repeats"][0]["open_nudges"], 2)

        # Rung 2 SOP fix is allowed without smoke_test, and does NOT clear Rung 3/4 repeat debt
        log_sys_fix(self.cfg, "transient_skip", 2, ["docs/FLEET_SOP.md"], "")
        s_r2 = summarize_ledger(self.cfg)
        self.assertEqual(s_r2["fixes_by_rung"]["2"], 1)
        self.assertEqual(len(s_r2["unsystematized_repeats"]), 1)
        self.assertEqual(s_r2["unsystematized_repeats"][0]["highest_rung_fix"], 2)

        # Rung 3/4 fix requires non-empty smoke_test
        with self.assertRaises(ValueError):
            log_sys_fix(self.cfg, "transient_skip", 3, ["lts_fleet/claims.py"], "")
        with self.assertRaises(ValueError):
            log_sys_fix(self.cfg, "transient_skip", 4, ["lts_fleet/claims.py"], "   ")
        with self.assertRaises(ValueError):
            log_sys_fix(self.cfg, "transient_skip", 1, ["lts_fleet/claims.py"], "ok")

        # Complete Rung 4 fix clears open repeat debt cleanly
        log_sys_fix(
            self.cfg,
            "transient_skip",
            4,
            ["lts_fleet/claims.py"],
            "unittest tests.test_fleet pass",
            kind="skip_fix",
            purged_poisoned_state=True,
            propagated=True,
        )
        s3 = summarize_ledger(self.cfg)
        self.assertEqual(s3["unsystematized_repeats"], [])
        self.assertEqual(s3["fixes_by_rung"]["4"], 1)
        self.assertEqual(s3["incomplete_fixes"], [])

        # incomplete_fixes catches poison-sensitive skip_fix without purged_poisoned_state=True
        log_sys_fix(
            self.cfg,
            "stale_skip_poison",
            3,
            ["lts_fleet/claims.py"],
            "smoke test ok",
            kind="skip_fix",
            purged_poisoned_state=False,
        )
        s4 = summarize_ledger(self.cfg)
        self.assertEqual(len(s4["incomplete_fixes"]), 1)
        self.assertEqual(s4["incomplete_fixes"][0]["category"], "stale_skip_poison")
        self.assertIn("missing_purged_poisoned_state", s4["incomplete_fixes"][0]["incomplete_reasons"])

        # log_sys_harvest enforces Rung 3/4 smoke_test and surfaces in recent_harvests
        with self.assertRaises(ValueError):
            log_sys_harvest(self.cfg, "a", "omega_prepass", 3, ["lts_fleet/lean_ops.py"], "")
        hrec = log_sys_harvest(
            self.cfg,
            "solver-a",
            "omega_prepass",
            3,
            ["lts_fleet/lean_ops.py"],
            "unittest ok",
            propagated=True,
            impact_solves_per_hr="+1.5/hr",
        )
        self.assertEqual(hrec["type"], "harvest")
        self.assertEqual(hrec["source_worker"], "a")

        s5 = summarize_ledger(self.cfg)
        self.assertEqual(s5["total_harvests"], 1)
        self.assertEqual(len(s5["recent_harvests"]), 1)
        self.assertEqual(s5["recent_harvests"][0]["pattern"], "omega_prepass")
        self.assertEqual(s5["recent_harvests"][0]["impact_solves_per_hr"], "+1.5/hr")
        self.assertEqual(len(read_ledger(self.cfg)), s5["entries_count"])

    def test_atomic_root_inliner_and_statement_auditor(self) -> None:
        """Deterministic root inliner (imports, guards, atomic_bundle fallback) & pre-flight statement auditor."""
        # --- Part A: inline_root_proof ---
        inl_dir = self.ws / "inliner"
        inl_dir.mkdir(parents=True, exist_ok=True)
        h1_p = inl_dir / "mo-42.R1.H1.lean"
        h2_p = inl_dir / "mo-42.R1.H2.lean"
        root_p = inl_dir / "mo-42.R1.lean"
        out_p = inl_dir / "mo-42.lean"

        h1_p.write_text(
            "import Mathlib.Data.Nat.Basic\n"
            "import OMAReductions.mo-42.R1\n"
            "-- sorry axiom native_decide inside comment\n"
            "/- nested /- sorry -/ comment -/\n"
            "set_option maxHeartbeats 400000 in\n"
            "lemma h1 : 1 + 1 = 2 := rfl\n",
            encoding="utf-8",
        )
        h2_p.write_text(
            "import Mathlib.Data.Nat.Basic\n"
            "import Mathlib.Algebra.Ring.Basic\n"
            "import OMAReductions.R_mo_42_R1\n"
            "lemma h2 : 2 + 2 = 4 := rfl\n",
            encoding="utf-8",
        )
        root_p.write_text(
            "import Mathlib.Data.Nat.Basic\n"
            "import OMAReductions.mo_42.R1\n"
            "theorem OMA.solution : 1 + 1 = 2 ∧ 2 + 2 = 4 := ⟨h1, h2⟩\n",
            encoding="utf-8",
        )

        res1 = inline_root_proof(
            "mo-42",
            root_p,
            [h1_p, h2_p],
            out_path=out_p,
            required_import="OMAStatements.mo_42",
        )
        res2 = inline_root_proof(
            "mo-42",
            root_p,
            [h1_p, h2_p],
            required_import="import OMAStatements.mo_42",
        )
        self.assertTrue(res1["ok"])
        self.assertEqual(res1["helper_count"], 2)
        self.assertEqual(res1["content"], res2["content"])
        self.assertTrue(out_p.is_file())
        self.assertEqual(out_p.read_text(encoding="utf-8"), res1["content"])
        self.assertEqual(res1["content"].splitlines()[0], "import OMAStatements.mo_42")
        self.assertEqual(
            res1["imports"],
            [
                "import OMAStatements.mo_42",
                "import Mathlib.Data.Nat.Basic",
                "import Mathlib.Algebra.Ring.Basic",
            ],
        )
        self.assertNotIn("OMAReductions", res1["content"])
        self.assertIn("namespace Internal_mo_42_R1_H1", res1["content"])
        self.assertIn("open Internal_mo_42_R1_H1 Internal_mo_42_R1_H2", res1["content"])

        # Hard soundness & structural rejections
        bad_cases = (
            ("sorry", "theorem h : True := by sorry\n", "sorry"),
            ("axiom", "axiom fake : False\n", "axiom"),
            ("set_option", "set_option maxHeartbeats 400000\ntheorem h : True := trivial\n", "set_option"),
            ("namespace", "namespace UnclosedNs\ntheorem h : True := trivial\n", "unclosed"),
        )
        for label, body, expected_tok in bad_cases:
            bad_h = inl_dir / f"bad_{label}.lean"
            bad_out = inl_dir / f"out_{label}.lean"
            bad_h.write_text(body, encoding="utf-8")
            bad_res = inline_root_proof("mo-42", root_p, [bad_h], out_path=bad_out)
            self.assertFalse(bad_res["ok"], label)
            self.assertEqual(bad_res["fallback"], "none", label)
            self.assertTrue(any(expected_tok in e.lower() for e in bad_res["errors"]), bad_res["errors"])
            self.assertFalse(bad_out.exists(), label)

        # >max_bytes returns structured atomic_bundle fallback
        cap_out = inl_dir / "capped_out.lean"
        res_cap = inline_root_proof(
            "mo-42",
            root_p,
            [h1_p, h2_p],
            out_path=cap_out,
            max_bytes=64,
            required_import="OMAStatements.mo_42",
        )
        self.assertFalse(res_cap["ok"])
        self.assertEqual(res_cap["fallback"], "atomic_bundle")
        self.assertGreater(res_cap["bytes"], 64)
        self.assertIn("atomic-submit", res_cap["reason"])
        self.assertFalse(cap_out.exists())

        # --- Part B: audit_statement_text / audit_statement_file ---
        clean_mo_stmt = "import Mathlib\ntheorem OMA.statement : ∀ n : Nat, n + 0 = n := by sorry\n"
        clean_erdos_stmt = "import FormalConjectures.Util.ProblemImports\ntheorem OMA.statement : ∃ n : Nat, n > 0 := by sorry\n"

        # Hard blocks: placeholder_true, zfc_independent, mo_closed, oeis_kw_dead_uned
        r_ph = audit_statement_text("mo-10", "import Mathlib\ntheorem OMA.statement : True := by sorry\n")
        self.assertFalse(r_ph["ok"])
        self.assertEqual(r_ph["severity"], "block")
        self.assertIn("placeholder_true", r_ph["flags"])

        r_zfc = audit_statement_text(
            "mo-11",
            "/-- Known to be independent of ZFC. -/\n" + clean_mo_stmt,
        )
        self.assertFalse(r_zfc["ok"])
        self.assertEqual(r_zfc["severity"], "block")
        self.assertIn("zfc_independent", r_zfc["flags"])

        r_closed = audit_statement_text("mo-12", clean_mo_stmt, metadata={"closed": True, "closed_reason": "duplicate"})
        self.assertFalse(r_closed["ok"])
        self.assertEqual(r_closed["severity"], "block")
        self.assertIn("mo_closed", r_closed["flags"])

        r_oeis_dead = audit_statement_text("oeis-A000001", clean_mo_stmt, metadata={"keywords": ["nonn", "uned"]})
        self.assertFalse(r_oeis_dead["ok"])
        self.assertEqual(r_oeis_dead["severity"], "block")
        self.assertIn("oeis_kw_dead_uned", r_oeis_dead["flags"])

        # Clean mo and erdos statements pass with calibrated family thresholds
        r_mo_ok = audit_statement_text("mo-12345", clean_mo_stmt)
        self.assertTrue(r_mo_ok["ok"])
        self.assertEqual(r_mo_ok["family"], "mo")
        self.assertEqual(r_mo_ok["severity"], "pass")
        self.assertEqual(r_mo_ok["threshold"], FAMILY_BLOCK_THRESHOLDS["mo"])
        self.assertEqual(r_mo_ok["flags"], [])

        r_erdos_ok = audit_statement_text("erdos-101", clean_erdos_stmt)
        self.assertTrue(r_erdos_ok["ok"])
        self.assertEqual(r_erdos_ok["family"], "erdos")
        self.assertEqual(r_erdos_ok["severity"], "pass")
        self.assertEqual(r_erdos_ok["threshold"], FAMILY_BLOCK_THRESHOLDS["erdos"])
        self.assertEqual(r_erdos_ok["flags"], [])

        # Family-calibrated soft threshold contrast (score=0.70 blocks oeis@0.65, warns/passes mo@0.80 & erdos@0.85)
        soft_stmt = "theorem OMA.statement : False := by sorry\n"
        r_soft_oeis = audit_statement_text("oeis-A123456", soft_stmt)
        r_soft_mo = audit_statement_text("mo-123456", soft_stmt)
        r_soft_erdos = audit_statement_text("erdos-123", soft_stmt)
        self.assertEqual(detect_problem_family("oeis-A123456"), "oeis")
        self.assertAlmostEqual(r_soft_oeis["score"], 0.70, places=2)
        self.assertFalse(r_soft_oeis["ok"])
        self.assertEqual(r_soft_oeis["severity"], "block")
        self.assertTrue(r_soft_mo["ok"])
        self.assertEqual(r_soft_mo["severity"], "warn")
        self.assertTrue(r_soft_erdos["ok"])
        self.assertEqual(r_soft_erdos["severity"], "warn")

        # File wrapper passes on valid statement file and blocks missing file
        stmt_fp = self.ws / "mo-900.lean"
        stmt_fp.write_text(clean_mo_stmt, encoding="utf-8")
        self.assertTrue(audit_statement_file("mo-900", stmt_fp)["ok"])
        r_missing = audit_statement_file("mo-901", self.ws / "nonexistent.lean")
        self.assertFalse(r_missing["ok"])
        self.assertIn("empty_statement", r_missing["flags"])

    def test_lean_scanners_and_inliner_hardening(self) -> None:
        """Two-state block comment scanner, char literals, raw strings, and guillemeted namespaces."""
        from lts_fleet.inliner import inline_root_proof, strip_lean_comments as inliner_strip
        from lts_fleet.lean_ops import strip_lean_comments as lean_ops_strip

        # Block comment containing `--` before `-/` must NOT swallow following code
        src_nested = "import Mathlib\n/- outer -- -/\ntheorem OMA.solution : True := trivial\n"
        for stripped in (inliner_strip(src_nested), lean_ops_strip(src_nested)):
            self.assertIn("theorem OMA.solution", stripped)
            self.assertNotIn("-/", stripped)

        # Char literal `'"'` and raw string `r#"\"#` must not desynchronize string scanning
        red_p = self.ws / "red_hard.lean"
        hlp_p = self.ws / "hlp_hard.lean"
        out_p = self.ws / "out_hard.lean"
        hlp_p.write_text(
            'import Mathlib\n'
            'namespace «123»\n'
            'def quoteChar : Char := \'"\'\n'
            'def rawStr : String := r#"\\"#\n'
            'lemma helper_ok : True := trivial\n'
            'end «123»\n',
            encoding="utf-8",
        )
        red_p.write_text(
            'import Mathlib\n'
            'theorem OMA.solution : True := «123».helper_ok\n',
            encoding="utf-8",
        )
        res = inline_root_proof("hard-demo", red_p, [hlp_p], out_path=out_p)
        self.assertTrue(res["ok"], res)
        merged = out_p.read_text(encoding="utf-8")
        self.assertIn("namespace «123»", merged)
        self.assertIn("end «123»", merged)

    def test_compile_slot_gate_shipping_priority_and_worker_serialization(self) -> None:
        """Shipping-lane slot reservation and per-worker interactive compile serialization in CompileSlotGate."""
        host = HostSnapshot("linux", 16, 64.0, 48.0, 16.0, 10.0)
        budget = compute_budget("max", host=host, overrides={"max_concurrent_compiles": 3, "ram_reserve_gb": 4.0})
        probe = lambda: host

        # 1) Per-worker serialization: worker 'a' cannot hold 2 interactive slots concurrently, while 'b' can
        g_a1 = CompileSlotGate(self.cfg, budget=budget, label="compile:a", probe_fn=probe, priority="interactive", worker="a")
        g_a2 = CompileSlotGate(self.cfg, budget=budget, label="compile:a", probe_fn=probe, priority="interactive", worker="a")
        g_b1 = CompileSlotGate(self.cfg, budget=budget, label="compile:b", probe_fn=probe, priority="interactive", worker="b")
        g_a1.acquire(timeout_sec=1.0, poll_sec=0.02, quiet=True)
        try:
            with self.assertRaises(TimeoutError):
                g_a2.acquire(timeout_sec=0.08, poll_sec=0.02, quiet=True)
            g_b1.acquire(timeout_sec=1.0, poll_sec=0.02, quiet=True)
            g_b1.release()
        finally:
            g_a1.release()

        # 2) Shipping-lane slot reservation on 3 slots:
        #    - 1 active shipping + no second shipping waiter admits 2 interactive compiles (3/3 utilization)
        #    - A 3rd interactive compile is blocked, and a queued eligible shipping ticket reserves its slot
        g_ship1 = CompileSlotGate(self.cfg, budget=budget, label="verify:sub1", probe_fn=probe, priority="shipping")
        g_ship2 = CompileSlotGate(self.cfg, budget=budget, label="verify:sub2", probe_fn=probe, priority="shipping")
        g_int1 = CompileSlotGate(self.cfg, budget=budget, label="compile:a", probe_fn=probe, priority="interactive", worker="a")
        g_int2 = CompileSlotGate(self.cfg, budget=budget, label="compile:b", probe_fn=probe, priority="interactive", worker="b")
        g_int3 = CompileSlotGate(self.cfg, budget=budget, label="compile:c", probe_fn=probe, priority="interactive", worker="c")
        g_ship1.acquire(timeout_sec=1.0, poll_sec=0.02, quiet=True)
        try:
            g_int1.acquire(timeout_sec=1.0, poll_sec=0.02, quiet=True)
            try:
                g_int2.acquire(timeout_sec=1.0, poll_sec=0.02, quiet=True)
                try:
                    # 3/3 slots are now busy (1 shipping + 2 interactive): a 3rd interactive compile must block
                    with self.assertRaises(TimeoutError):
                        g_int3.acquire(timeout_sec=0.08, poll_sec=0.02, quiet=True)
                finally:
                    g_int2.release()

                # When a second eligible shipping ticket is waiting, interactive caps at 1/3 so shipping keeps the slot
                ship_wait_ticket = g_int2.slots_dir / f"wait_{int(time.time() * 1000)}_{os.getpid()}_shipq1.ticket"
                ship_wait_ticket.write_text(
                    json.dumps(
                        {
                            "pid": os.getpid(),
                            "token": "shipq1",
                            "label": "verify:sub2",
                            "priority": "shipping",
                            "ts": time.time(),
                            "mono_ts": time.monotonic(),
                            "stale_sec": 60.0,
                            "max_age_sec": 960.0,
                            "max_slots": 3,
                            "ram_needed": budget.ram_reserve_gb + budget.admit_floor_gb,
                        }
                    )
                    + "\n",
                    encoding="utf-8",
                )
                try:
                    with self.assertRaises(TimeoutError):
                        g_int2.acquire(timeout_sec=0.08, poll_sec=0.02, quiet=True)
                finally:
                    ship_wait_ticket.unlink(missing_ok=True)

                # 2nd shipping verify MUST be admitted into the reserved slot!
                g_ship2.acquire(timeout_sec=1.0, poll_sec=0.02, quiet=True)
                g_ship2.release()
            finally:
                g_int1.release()
        finally:
            g_ship1.release()

    def test_no_private_secrets_or_personal_paths_in_repo(self) -> None:
        """Scan tracked repo files only (never gitignored clones/configs) for secrets, personal paths, or internal dev labels."""
        # Build regex parts via concatenation so this file itself can be scanned without self-matching
        p_priv = "BEGIN (?:OPENSSH|RSA|EC|DSA|ENCRYPTED )?PRIVATE " + "KEY"
        p_ghp = "gh[oprsu]_" + "[A-Za-z0-9_]{20,}"
        p_pat = "github_" + "pat_[A-Za-z0-9_]{20,}"
        p_aws = "AK" + "IA[0-9A-Z]{16}"
        p_sk = "sk-" + "[A-Za-z0-9_-]{16,}"
        p_aiza = "AI" + "za[0-9A-Za-z_-]{35}"
        p_hf = "hf_" + "[A-Za-z0-9]{20,}"
        p_tskey = "ts" + "key-[A-Za-z0-9_-]{10,}"
        p_xox = "xox" + "[bpars]-[A-Za-z0-9-]{10,}"
        p_jwt = "eyJ" + r"[A-Za-z0-9_-]{10,}\." + "eyJ" + r"[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+"
        p_tsnet = r"[A-Za-z0-9._-]+\." + "ts" + r"\.net\b"
        p_win = r"[A-Za-z]:(?:\\\\|\\|/)Users(?:\\\\|\\|/)[A-Za-z0-9._-]+"
        p_wsl = "/mnt/[a-z]/Users" + "/[A-Za-z0-9._-]+"
        p_mac = "/Users" + "/[A-Za-z0-9._-]+"
        p_lin = "/home" + "/(?!linuxbrew(?:/|\\b))[A-Za-z0-9._-]+"
        p_audit_id = r"\b[ABCDLX]" + r"[1-9]\.\d+\b"
        p_audit_dash = r"\b[ABCDLX]" + r"[1-9]-\d+\b"
        p_test_id = r"\btest_[abcdlx]" + r"[1-9]_\d+"
        p_owner_dec = r"\bOwner\s+" + r"Decision\b"
        p_wave = r"\bWave\s+" + r"[123](?:/[123])?\b"
        forbidden = re.compile(
            "|".join(
                [
                    p_priv,
                    p_ghp,
                    p_pat,
                    p_aws,
                    p_sk,
                    p_aiza,
                    p_hf,
                    p_tskey,
                    p_xox,
                    p_jwt,
                    p_tsnet,
                    p_win,
                    p_wsl,
                    p_mac,
                    p_lin,
                    p_audit_id,
                    p_audit_dash,
                    p_test_id,
                    p_owner_dec,
                    p_wave,
                ]
            ),
            re.I,
        )
        email_re = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b", re.I)
        allowed_email_domains = (
            "example.com",
            "example.org",
            "example.net",
            "example.invalid",
            "users.noreply.github.com",
        )
        win_other_re = re.compile(
            r"(?<![A-Za-z0-9_])[A-Za-z]:(?:\\\\|\\|/)(?!Users\b)([A-Za-z0-9._-]+)",
            re.I,
        )
        allowed_win_roots = {
            "windows",
            "program",
            "programdata",
            "msys64",
            "tools",
            "path",
            "lefttosolve-fleet",
            "nonexistent",
            "escape",
            "ws",
            "r",
            "n",
            "t",
        }
        public_doc_forbidden = re.compile(
            "|".join(
                [
                    "audit" + r"-v0\d+\b",
                    "massive" + r"[- ]audit\b",
                    r"\b(?:" + "TO" + "DO" + "|" + "FIX" + "ME" + r")\b",
                ]
            ),
            re.I,
        )

        def _scan_text(rel_label: str, txt: str, *, is_public_doc: bool) -> list[str]:
            hits: list[str] = []
            for m in forbidden.finditer(txt):
                hits.append(f"{rel_label}: matched '{m.group(0)}'")
            for m in email_re.finditer(txt):
                dom = m.group(1).lower()
                if not any(dom == a or dom.endswith("." + a) for a in allowed_email_domains):
                    hits.append(f"{rel_label}: email '{m.group(0)}'")
            for m in win_other_re.finditer(txt):
                if m.group(1).lower() not in allowed_win_roots:
                    hits.append(f"{rel_label}: winpath '{m.group(0)}'")
            if is_public_doc:
                for m in public_doc_forbidden.finditer(txt):
                    hits.append(f"{rel_label}: pubdoc '{m.group(0)}'")
            return hits

        # Self-test: synthetic concatenated tokens must ALL be caught (including multiple leaks in one string)
        fake_sk = "sk-" + "1234567890abcdef1234"
        fake_aiza = "AI" + "za" + ("B" * 35)
        fake_hf = "hf_" + "abcdefghijklmnopqrstuv"
        fake_tskey = "ts" + "key-auth-1234567890"
        fake_xox = "xox" + "b-1234567890-abcdef"
        fake_jwt = "eyJ" + "abcdefghijkl" + ".eyJ" + "mnopqrstuvwx" + ".sig12345678"
        fake_tsnet = "alice" + "@internal." + "ts" + ".net"
        fake_audit_ver = "audit" + "-v099"
        fake_massive = "massive" + "-audit"
        fake_email = "bob" + "@company.corp"
        fake_winpath = "G:\\" + "PrivateProj\\secret"
        fake_aid_dot = "X" + "4.12"
        fake_aid_dash = "D" + "1-33"
        fake_tid = "test_" + "x4_12"
        for sample in (
            fake_sk,
            fake_aiza,
            fake_hf,
            fake_tskey,
            fake_xox,
            fake_jwt,
            fake_tsnet,
            fake_email,
            fake_winpath,
            fake_aid_dot,
            fake_aid_dash,
            fake_tid,
        ):
            self.assertTrue(_scan_text("<selftest>", sample, is_public_doc=False), f"Missed leak: {sample!r}")
        for sample in (fake_audit_ver, fake_massive, "TO" + "DO"):
            self.assertTrue(_scan_text("<selftest-doc>", sample, is_public_doc=True), f"Missed pubdoc leak: {sample!r}")
        multi_hits = _scan_text("<selftest-multi>", f"{fake_sk} and {fake_hf}", is_public_doc=False)
        self.assertEqual(len(multi_hits), 2, multi_hits)
        self.assertEqual(_scan_text("<selftest-ok>", "dev" + "@example.com C:\\Program Files\\Git", is_public_doc=True), [])

        files_by_res: dict[Path, Path] = {}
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
                        files_by_res[fp.resolve()] = fp
        if not files_by_res:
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
                files_by_res[fp.resolve()] = fp
        for extra_rel in (
            "fleet.config.example.json",
            "MANIFEST.in",
            "pyproject.toml",
            "extras/windows/local_orphan_guard.ps1",
        ):
            efp = REPO_ROOT / extra_rel
            if efp.is_file():
                files_by_res[efp.resolve()] = efp

        leaks: list[str] = []
        binary_exts = {".gif", ".png", ".jpg", ".jpeg", ".webp", ".ico", ".zip", ".gz", ".whl", ".pyc"}
        for fp in sorted(files_by_res.values(), key=lambda p: p.relative_to(REPO_ROOT).as_posix()):
            if fp.suffix.lower() in binary_exts:
                continue
            rel_posix = fp.relative_to(REPO_ROOT).as_posix()
            is_public_doc = (
                rel_posix in ("README.md", "AGENTS.md", "CLAUDE.md")
                or rel_posix.startswith(("docs/", "prompts/"))
            ) and fp.suffix.lower() == ".md"
            txt = fp.read_text(encoding="utf-8", errors="replace")
            leaks.extend(_scan_text(rel_posix, txt, is_public_doc=is_public_doc))
        self.assertEqual(leaks, [], f"Leaked secrets or personal paths found: {leaks}")

    def test_harvested_diag_tags_reported_solved_pr_path_commit_gate_and_win_retry(self) -> None:
        from lts_fleet.backend import _extract_diagnostics
        from lts_fleet.backends import extract_hard_lean_errors, format_lean_diagnostics
        from lts_fleet.claims import check_remote_taken
        from lts_fleet.http_util import (
            check_reported_solved_elsewhere,
            pr_touches_exact_path,
            query_pending_earliest_status,
        )
        from lts_fleet.resources import CompileSlotGate, HostSnapshot, ManagedProcResult, compute_budget

        # 1. Lean 4.33 named diagnostic tags
        sample = "\n".join([
            "foo.lean:12:4: error(lean.unknownIdentifier): unknown identifier 'bar'",
            "foo.lean:15:2: warning(linter.unusedVariables): unused variable 'x'",
            "error(lean.elaborator): failed to elaborate",
        ])
        diags = _extract_diagnostics(sample)
        self.assertEqual(len(diags), 2)
        hard = extract_hard_lean_errors(sample)
        self.assertEqual(len(hard), 2)
        fmt = format_lean_diagnostics(sample, 1)
        self.assertEqual(fmt["error_count"], 2)
        self.assertEqual(fmt["diagnostic_count"], 2)

        # 2. REPORTED SOLVED ELSEWHERE guard (strict header, no template boilerplate false positive, fail-open)
        with mock.patch("lts_fleet.http_util.http_get_text", return_value=(200, "SOLVED ELSEWHERE: <url> template")):
            self.assertIsNone(check_reported_solved_elsewhere("tpl-1", cfg=self.cfg))
        with mock.patch(
            "lts_fleet.http_util.http_get_text",
            return_value=(
                200,
                "== STATUS: REPORTED SOLVED ELSEWHERE, BEING CHECKED\nSOLVED ELSEWHERE: https://example.org/p.pdf\n",
            ),
        ):
            rse = check_reported_solved_elsewhere("ext-1", cfg=self.cfg)
            self.assertIsNotNone(rse)
            assert rse is not None
            self.assertIn("REPORTED SOLVED ELSEWHERE", rse)
            self.assertIn("https://example.org/p.pdf", rse)
        with mock.patch("lts_fleet.http_util.http_get_text", return_value=(404, "")):
            self.assertIsNone(check_reported_solved_elsewhere("miss-1", cfg=self.cfg))

        with mock.patch("lts_fleet.claims.check_local_upstream_merged", return_value=None), \
             mock.patch("lts_fleet.claims.find_raced_cache", return_value=None), \
             mock.patch("lts_fleet.claims.check_live_race_status", return_value=({}, True, "")), \
             mock.patch("lts_fleet.claims.fetch_problem_meta", return_value=None), \
             mock.patch(
                 "lts_fleet.claims.check_reported_solved_elsewhere",
                 return_value="root ext-1 is REPORTED SOLVED ELSEWHERE, BEING CHECKED",
             ):
            self.assertIsNotNone(check_remote_taken(self.cfg, "ext-1.R1.H1"))
            self.cfg.data.setdefault("discovery", {})["allow_reported_solved_elsewhere"] = True
            self.assertIsNone(check_remote_taken(self.cfg, "ext-2.R1.H1"))
            self.cfg.data["discovery"]["allow_reported_solved_elsewhere"] = False

        # 3. PR exact-path filtering ignores statements/-only PRs
        self.assertFalse(pr_touches_exact_path({"files": [{"path": "statements/foo.lean"}]}, "proofs/foo.lean"))
        self.assertTrue(pr_touches_exact_path({"files": [{"path": "proofs/foo.lean"}]}, "proofs/foo.lean"))
        self.assertTrue(pr_touches_exact_path({}, "proofs/foo.lean"))
        payload = {
            "earliest": {
                "proofs/foo.lean": {"by": "rival", "pr": 42, "files": [{"path": "statements/foo.lean"}]}
            }
        }
        with mock.patch("lts_fleet.http_util.http_get_json", return_value=(200, payload)):
            earliest, ok, _ = query_pending_earliest_status(["proofs/foo.lean"], cfg=self.cfg, use_cache=False)
        self.assertTrue(ok)
        self.assertEqual(earliest, {})

        # 4. Windows commit-charge gate + bypass_slot0 + periodic wait heartbeat
        high_commit = HostSnapshot("win32", 16, 64.0, 48.0, 16.0, 25.0, commit_used_pct=92.0)
        budget = compute_budget("balanced", host=high_commit, overrides={"max_concurrent_compiles": 2})
        g1 = CompileSlotGate(self.cfg, budget=budget, label="s1", probe_fn=lambda: high_commit)
        g2 = CompileSlotGate(self.cfg, budget=budget, label="s2", probe_fn=lambda: high_commit)
        g1.acquire(timeout_sec=1.0, poll_sec=0.05, quiet=True)
        try:
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                with self.assertRaises(TimeoutError):
                    g2.acquire(timeout_sec=0.2, poll_sec=0.05, quiet=False)
            msg = err_buf.getvalue()
            self.assertIn("commit=92%/87%", msg)
            self.assertIn("NOT hung", msg)
        finally:
            g1.release()

        # 5. LocalBackend.compile Windows transient .olean mmap retry
        fake_fc = self.cfg.paths.root / "fake_fc_win"
        fake_fc.mkdir(parents=True, exist_ok=True)
        fake_lean = fake_fc / "Test.lean"
        fake_lean.write_text("theorem t : True := trivial\n", encoding="utf-8")
        be = LocalBackend(self.cfg)
        calls = {"n": 0}

        def _fake_proc(*_a, **_kw):
            calls["n"] += 1
            if calls["n"] == 1:
                return ManagedProcResult(1, "", "failed to read file Foo.olean", False)
            return ManagedProcResult(0, "ok", "", False)

        with mock.patch("lts_fleet.backend.sys.platform", "win32"), \
             mock.patch("lts_fleet.resources.probe_host", return_value=HostSnapshot("win32", 8, 32.0, 20.0, 12.0, 37.5)), \
             mock.patch("lts_fleet.backend._WIN_COMPILE_RETRY_DELAY_SEC", 0.0), \
             mock.patch.object(self.cfg, "resolve_elan_env", return_value=dict(os.environ)), \
             mock.patch.object(self.cfg, "resolve_lake", return_value="/fake/lake"), \
             mock.patch("lts_fleet.backend.CompileSlotGate.acquire", return_value=0.0), \
             mock.patch("lts_fleet.backend.CompileSlotGate.release", return_value=None), \
             mock.patch("lts_fleet.backend.run_managed_subprocess", side_effect=_fake_proc), \
             contextlib.redirect_stderr(io.StringIO()):
            cres = be.compile(CompileRequest(worker="a", file_path=fake_lean, fc_dir=fake_fc, oma_dir=self.cfg.paths.oma_root))
        self.assertEqual(cres.exit_code, 0)
        self.assertEqual(calls["n"], 2)

    def test_legacy_cut_keys_ignored_on_load_stripped_on_save_and_constants(self) -> None:
        import lts_fleet
        from lts_fleet import inliner as inliner_mod
        from lts_fleet.config import (
            CI_MEMORY_CEILING_MB,
            DEFAULT_CONFIG,
            DEFAULT_MAX_NON_PROOF_BYTES,
            DEFAULT_MAX_PROOF_BYTES,
            DEFAULT_POOL,
            derive_rss_cap_mb,
        )

        self.assertEqual(lts_fleet.__version__, "0.7.0")
        self.assertEqual(CI_MEMORY_CEILING_MB, 16384)
        self.assertEqual(DEFAULT_MAX_PROOF_BYTES, 1894400)
        self.assertEqual(DEFAULT_MAX_NON_PROOF_BYTES, 524288)
        self.assertEqual(inliner_mod.DEFAULT_MAX_INLINED_BYTES, 1_638_400)
        self.assertEqual(derive_rss_cap_mb(2048, verify=False), 4096)
        self.assertEqual(derive_rss_cap_mb(8192, verify=False), 9216)
        self.assertEqual(derive_rss_cap_mb(8192, verify=True), 16384)
        self.assertEqual(derive_rss_cap_mb(20000, verify=True), 22048)

        self.assertIs(DEFAULT_CONFIG["hygiene"]["orphan_guard_enabled"], True)
        example_cfg = json.loads((REPO_ROOT / "fleet.config.example.json").read_text(encoding="utf-8"))
        for doc in (DEFAULT_CONFIG, example_cfg):
            self.assertNotIn("daily_budget_usd", doc["pools"][0])
            self.assertNotIn("max_attempt_minutes", doc["pools"][0])
            for k in ("rss_cap_mb", "verify_rss_cap_mb"):
                self.assertNotIn(k, doc["resources"])
            for k in ("orphan_guard_enforce", "max_worker_rss_mb"):
                self.assertNotIn(k, doc["hygiene"])
            for k in ("north_star_metric", "ci_memory_ceiling_mb"):
                self.assertNotIn(k, doc["overseer"])
        self.assertNotIn("daily_budget_usd", DEFAULT_POOL)
        self.assertNotIn("max_attempt_minutes", DEFAULT_POOL)

    def test_check_max_proof_bytes_split_proof_vs_non_proof_defaults(self) -> None:
        from lts_fleet import lean_ops

        oma_dir = self.ws / "size_check_oma"
        for sub in ("proofs", "reductions", "statements"):
            (oma_dir / sub).mkdir(parents=True, exist_ok=True)

        proof_ok = oma_dir / "proofs" / "big_ok.lean"
        proof_ok.write_bytes(b"a" * (1800 * 1024))
        ok_p, msg_p = lean_ops.check_max_proof_bytes(self.cfg, oma_dir, proof_ok)
        self.assertTrue(ok_p, msg_p)

        proof_bad = oma_dir / "proofs" / "too_big.lean"
        proof_bad.write_bytes(b"a" * (1894400 + 1))
        ok_pb, msg_pb = lean_ops.check_max_proof_bytes(self.cfg, oma_dir, proof_bad)
        self.assertFalse(ok_pb)
        self.assertIn("OVER_MAX_BYTES", msg_pb)

        for sub in ("reductions", "statements"):
            non_ok = oma_dir / sub / "ok.lean"
            non_ok.write_bytes(b"a" * 524288)
            ok_n, msg_n = lean_ops.check_max_proof_bytes(self.cfg, oma_dir, non_ok)
            self.assertTrue(ok_n, f"{sub} 512 KiB rejected: {msg_n}")

            non_bad = oma_dir / sub / "too_big.lean"
            non_bad.write_bytes(b"a" * (524288 + 1))
            ok_nb, msg_nb = lean_ops.check_max_proof_bytes(self.cfg, oma_dir, non_bad)
            self.assertFalse(ok_nb, f"{sub} >512 KiB unexpectedly accepted")
            self.assertIn("OVER_MAX_BYTES", msg_nb)

    def test_git_safe_directory_env_and_profile_own_partial_ranking(self) -> None:
        from lts_fleet import discover, resources

        # 1. _env_with_git_safe_directory scopes safe.directory to repo path; wildcard requires explicit opt-in
        repo_path = (self.cfg.paths.root / "repo-a").resolve()
        git_env = resources._env_with_git_safe_directory(["git", "-C", str(repo_path), "status"], {"PATH": "x"})
        self.assertIsNotNone(git_env)
        self.assertIn(f"safe.directory={repo_path.as_posix()}", str(git_env.get("GIT_CONFIG_PARAMETERS") or ""))
        self.assertNotIn("safe.directory=*", str(git_env.get("GIT_CONFIG_PARAMETERS") or ""))
        git_env_wc = resources._env_with_git_safe_directory(
            ["git", "status"], {"PATH": "x", "LTS_GIT_SAFE_DIRECTORY_WILDCARD": "1"}
        )
        self.assertIn("safe.directory=*", str(git_env_wc.get("GIT_CONFIG_PARAMETERS") or ""))
        self.assertEqual(
            resources._env_with_git_safe_directory(["python", "-c", "1"], {"PATH": "x"}),
            {"PATH": "x"},
        )

        # 2. _ours_done_problems includes known_credited_ids from profile_snapshot.json (skipping bare reductions)
        self.cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
        (self.cfg.paths.claims_dir / "profile_snapshot.json").write_text(
            json.dumps(
                {
                    "known_credited_ids": [
                        "mo-12345.R1.H1",
                        "mo-12345.R1",
                        "oeis-a999999.R2.H2",
                    ]
                }
            ),
            encoding="utf-8",
        )
        ours = discover._ours_done_problems(self.cfg)
        self.assertIn("mo-12345.R1.H1", ours)
        self.assertIn("oeis-a999999.R2.H2", ours)
        self.assertNotIn("mo-12345.R1", ours)

        # 3. tier="any" ranks P0_own_partial > P2_fresh_sweep (clean H1/H2) > P3_untouched_gems
        self.cfg.paths.tree_queue.write_text(
            json.dumps(
                {
                    "refreshed_epoch": int(time.time()),
                    "items": [
                        {
                            "tier": "P3_untouched_gems",
                            "rid": "untouched-p3.R1",
                            "root": "untouched-p3",
                            "depth": 1,
                            "open_leaves": 2,
                            "open_hs": ["H1", "H2"],
                            "targets": ["untouched-p3.R1.H1"],
                            "tractability_score": 90.0,
                        },
                        {
                            "tier": "P2_fresh_sweep",
                            "rid": "fresh-p2.R1",
                            "root": "fresh-p2",
                            "depth": 1,
                            "open_leaves": 1,
                            "open_hs": ["H2"],
                            "targets": ["fresh-p2.R1.H2"],
                            "tractability_score": 50.0,
                        },
                        {
                            "tier": "P0_own_partial",
                            "rid": "own-p0.R1",
                            "root": "own-p0",
                            "depth": 1,
                            "open_leaves": 1,
                            "open_hs": ["H2"],
                            "targets": ["own-p0.R1.H2"],
                            "tractability_score": 20.0,
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )
        ranked = [
            x["target"]
            for x in discover.next_targets(
                self.cfg, worker="a", mode="tree", live_pending_check=False, unsharded=True
            )
        ]
        self.assertEqual(ranked, ["own-p0.R1.H2", "fresh-p2.R1.H2", "untouched-p3.R1.H1"])

    def test_release_claim_retries_transient_unlink_and_reports_persistent_error(self) -> None:
        from lts_fleet import claims

        pid = "RetryUnlink.prob"
        _, lock_path = claims._claim_lock_path(self.cfg, pid)
        res_claim = claims.claim_problem(
            self.cfg,
            worker="a",
            problem_id=pid,
            skip_remote_check=True,
            allow_tier3=True,
        )
        self.assertTrue(res_claim.ok, res_claim.message)

        orig_unlink = Path.unlink
        calls: list[Path] = []

        def _transient_unlink(path_self: Path, missing_ok: bool = False) -> None:
            if path_self == lock_path:
                calls.append(path_self)
                if len(calls) == 1:
                    raise PermissionError("sharing violation")
            orig_unlink(path_self, missing_ok=missing_ok)

        with mock.patch.object(Path, "unlink", _transient_unlink), mock.patch.object(claims.time, "sleep"):
            res_rel = claims.release_problem(self.cfg, worker="a", problem_id=pid)
        self.assertTrue(res_rel.ok, res_rel.message)
        self.assertEqual(res_rel.exit_code, claims.RC_OK)
        self.assertIn("RELEASED:", res_rel.message)
        self.assertGreaterEqual(len(calls), 2)
        self.assertFalse(lock_path.exists())

        res_claim2 = claims.claim_problem(
            self.cfg,
            worker="a",
            problem_id=pid,
            skip_remote_check=True,
            allow_tier3=True,
        )
        self.assertTrue(res_claim2.ok, res_claim2.message)

        persist_calls: list[Path] = []

        def _persistent_unlink(path_self: Path, missing_ok: bool = False) -> None:
            if path_self == lock_path:
                persist_calls.append(path_self)
                raise PermissionError("sharing violation")
            orig_unlink(path_self, missing_ok=missing_ok)

        with mock.patch.object(Path, "unlink", _persistent_unlink), mock.patch.object(claims.time, "sleep"):
            res_fail = claims.release_problem(self.cfg, worker="a", problem_id=pid, reason="done test")
        self.assertFalse(res_fail.ok)
        self.assertEqual(res_fail.exit_code, 1)
        self.assertIn("RELEASE_ERROR:", res_fail.message)
        self.assertNotIn("no lock existed", res_fail.message)
        self.assertEqual(len(persist_calls), 6)
        self.assertTrue(lock_path.exists())
        orig_unlink(lock_path, missing_ok=True)

    def test_overseer_dynamic_depth_near_closure_and_cli_log_liveness(self) -> None:
        from lts_fleet import discover, overseer
        from lts_fleet.harnesses import dispatch as dispatch_mod

        # 1) Untouched depth-5 leaf is blocked under default settings
        untouched_d5 = "deep-untouched.R1.H1.R1.H1.R1.H1.R1.H1.R1.H1"
        r_blk = claim_problem(self.cfg, "a", untouched_d5, skip_remote_check=True)
        self.assertEqual(r_blk.exit_code, RC_DEEP_SPAM_BLOCKED)

        # 2) Near-closure depth-5 leaf (proved sibling, 1 open leaf remaining) is admitted into
        #    .tree_queue.json with deep_closer=True and claimable without --allow-deep
        oma = self.cfg.paths.oma_root
        (oma / "reductions").mkdir(parents=True, exist_ok=True)
        (oma / "proofs").mkdir(parents=True, exist_ok=True)
        closer_rid = "deep-closer.R1.H1.R1.H1.R1.H1.R1.H1.R1"
        closer_leaf = f"{closer_rid}.H2"
        (oma / "reductions" / f"{closer_rid}.lean").write_text(
            "def H1 : Prop := True\ndef H2 : Prop := True\n",
            encoding="utf-8",
        )
        (oma / "proofs" / f"{closer_rid}.H1.lean").write_text(
            "theorem OMA.solution : True := trivial\n",
            encoding="utf-8",
        )
        (oma / "reductions" / "deep-untouched.R1.H1.R1.H1.R1.H1.R1.H1.R1.lean").write_text(
            "def H1 : Prop := True\ndef H2 : Prop := True\n",
            encoding="utf-8",
        )
        discover.refresh_queues_coordinated(self.cfg, kinds=("tree",), max_depth=3, fetch_upstream=False)
        qdata = json.loads(self.cfg.paths.tree_queue.read_text(encoding="utf-8"))
        by_rid = {it["rid"]: it for it in qdata.get("items", [])}
        self.assertIn(closer_rid, by_rid)
        self.assertTrue(by_rid[closer_rid].get("deep_closer"))
        self.assertNotIn("deep-untouched.R1.H1.R1.H1.R1.H1.R1.H1.R1", by_rid)
        r_ok = claim_problem(self.cfg, "a", closer_leaf, skip_remote_check=True)
        self.assertTrue(r_ok.ok, r_ok.message)
        release_problem(self.cfg, "a", closer_leaf)

        # 3) Overseer dynamic max_depth=5 is NOT clamped by legacy block_depth_gte=4 and allows claiming depth 5
        strat = discover.save_fleet_strategy(
            self.cfg,
            {"max_depth": 5, "allow_deep_closers": True, "deep_closer_max_open": 2, "deep_closer_max_depth": 6},
            updated_by="overseer",
        )
        self.assertEqual(strat["max_depth"], 5)
        r_d5 = claim_problem(self.cfg, "b", untouched_d5, skip_remote_check=True)
        self.assertTrue(r_d5.ok, r_d5.message)
        release_problem(self.cfg, "b", untouched_d5)

        # 4) Active CLI worker log mtime prevents false IDLE_OR_STALLED even when heartbeat is >30m old
        now = time.time()
        live_log = self.cfg.paths.root / "live_a.log"
        live_log.write_text("streaming...\n", encoding="utf-8")
        hb_a = self.cfg.paths.heartbeats_dir / "a.json"
        hb_a.parent.mkdir(parents=True, exist_ok=True)
        hb_a.write_text(json.dumps({"worker": "a", "kind": "handoff", "ts_epoch": now - 35 * 60}), encoding="utf-8")
        old_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 3600.0))
        mock_ps = {
            "pools": [
                {
                    "name": "default",
                    "mode": "cli_dispatch",
                    "workers": [
                        {"worker": "a", "running": True, "started_at": old_iso, "log_path": str(live_log)},
                    ],
                }
            ]
        }
        with (
            mock.patch.object(dispatch_mod, "pool_runtime_status", return_value=mock_ps),
            mock.patch("lts_fleet.overseer.probe_host", return_value=HostSnapshot("linux", 8, 32.0, 20.0, 12.0, 37.5, 1.2)),
        ):
            rep = overseer.run_audit(self.cfg, window_minutes=20)
        by_w = {w["worker"]: w for w in rep["workers"]}
        self.assertFalse(any("IDLE_OR_STALLED" in f for f in by_w["a"]["flags"]), by_w["a"]["flags"])

    def test_unconfigured_stale_heartbeats_ignored_and_pool_shrink_preserves_names(self) -> None:
        from lts_fleet.service import FleetService, _merge_omitted_pool_fields
        from lts_fleet.profile_sync import build_overview_feeds

        # 1) run_audit ignores stale (>15m) unconfigured heartbeats, keeps fresh (<15m) and active compile slots
        now = time.time()
        hb_dir = self.cfg.paths.heartbeats_dir
        hb_dir.mkdir(parents=True, exist_ok=True)
        stale_hb = hb_dir / "q.json"
        stale_hb.write_text(json.dumps({"worker": "q", "kind": "discover", "ts_epoch": now - 90 * 60}), encoding="utf-8")
        fresh_hb = hb_dir / "r.json"
        fresh_hb.write_text(json.dumps({"worker": "r", "kind": "discover", "ts_epoch": now - 2 * 60}), encoding="utf-8")
        with mock.patch("lts_fleet.overseer.probe_host", return_value=HostSnapshot("linux", 8, 32.0, 20.0, 12.0, 37.5, 1.2)):
            rep = run_audit(self.cfg, window_minutes=20)
        by_w = {w["worker"]: w for w in rep["workers"]}
        self.assertNotIn("q", by_w)
        self.assertIn("r", by_w)
        self.assertIn("UNCONFIGURED_WORKER", by_w["r"]["flags"])

        # Active remote compile slot for an unconfigured worker is still surfaced
        with (
            mock.patch(
                "lts_fleet.overseer.snapshot_remote_compile_slots",
                return_value=[{"worker": "s", "target": "foo.lean", "age_sec": 12}],
            ),
            mock.patch("lts_fleet.overseer.probe_host", return_value=HostSnapshot("linux", 8, 32.0, 20.0, 12.0, 37.5, 1.2)),
        ):
            rep_slot = run_audit(self.cfg, window_minutes=20)
        by_w_slot = {w["worker"]: w for w in rep_slot["workers"]}
        self.assertIn("s", by_w_slot)
        self.assertIn("UNCONFIGURED_WORKER", by_w_slot["s"]["flags"])

        # build_overview_feeds does not fall back UNCONFIGURED_WORKER pool="" to "default"
        feeds = build_overview_feeds(
            self.cfg,
            audit=rep,
            pools=[
                {"name": "default", "harness": "codex", "mode": "cli_dispatch", "runtime_workers": []},
                {"name": "claude-code", "harness": "claude-code", "mode": "cli_dispatch", "runtime_workers": []},
            ],
            realtime_metrics={},
            raw_events=[],
        )
        uncfg_feed = [x for x in feeds["solvers"] if x["worker"] == "r"]
        self.assertEqual(len(uncfg_feed), 1)
        self.assertEqual(uncfg_feed[0]["pool"], "")

        # 2) _merge_omitted_pool_fields preserves worker_names on shrink AND grow without hijacking retired IDs
        baseline = [
            {"name": "default", "harness": "codex", "workers": 12, "worker_names": list("abcdefghijkl")},
            {"name": "claude-code", "harness": "claude-code", "workers": 12, "worker_names": list("mnopqrstuvwx")},
            {"name": "antigravity", "harness": "antigravity", "workers": 6, "worker_names": ["y", "z", "aa", "ab", "ac", "ad"]},
        ]
        shrunk = _merge_omitted_pool_fields(
            [
                {"name": "default", "harness": "codex", "workers": 6},
                {"name": "claude-code", "harness": "claude-code", "workers": 6},
                {"name": "antigravity", "harness": "antigravity", "workers": 6},
            ],
            baseline,
        )
        self.assertEqual(shrunk[0]["worker_names"], list("abcdef"))
        self.assertEqual(shrunk[1]["worker_names"], list("mnopqr"))
        self.assertEqual(shrunk[2]["worker_names"], ["y", "z", "aa", "ab", "ac", "ad"])

        # Growing default from 6 -> 8 keeps a..f and allocates g, h without colliding with claude-code or antigravity
        grown = _merge_omitted_pool_fields(
            [
                {"name": "default", "harness": "codex", "workers": 8},
                {"name": "claude-code", "harness": "claude-code", "workers": 6},
                {"name": "antigravity", "harness": "antigravity", "workers": 6},
            ],
            shrunk,
        )
        self.assertEqual(grown[0]["worker_names"], list("abcdefgh"))
        self.assertEqual(grown[1]["worker_names"], list("mnopqr"))
        self.assertEqual(grown[2]["worker_names"], ["y", "z", "aa", "ab", "ac", "ad"])

        # 3) save_settings prunes retired worker heartbeats unless worker holds an active claim lock
        cfg_data = {
            "schema_version": 2,
            "github_handle": "testuser",
            "pools": [
                {"name": "default", "harness": "codex", "model": "default", "workers": 4, "worker_names": ["a", "b", "c", "d"], "tier": "any"}
            ],
            "submission": {"mode": "site", "submitters": 1},
        }
        self.cfg.config_path.write_text(json.dumps(cfg_data), encoding="utf-8")
        (hb_dir / "c.json").write_text(json.dumps({"worker": "c", "kind": "discover", "ts_epoch": now - 120}), encoding="utf-8")
        (hb_dir / "d.json").write_text(json.dumps({"worker": "d", "kind": "discover", "ts_epoch": now - 120}), encoding="utf-8")
        (self.cfg.paths.claims_dir / "locked_d.lock").write_text(
            json.dumps({"solver": "d", "problem": "locked_d"}), encoding="utf-8"
        )
        svc = FleetService(self.cfg.config_path)
        with mock.patch("lts_fleet.service.probe_host", return_value=HostSnapshot("linux", 8, 32.0, 20.0, 12.0, 37.5, 1.2)):
            res = svc.save_settings(
                {"pools": [{"name": "default", "harness": "codex", "model": "default", "workers": 2, "tier": "any"}]},
                auto_regen_prompts=False,
            )
        self.assertTrue(res["ok"])
        self.assertEqual(res["config"]["pools"][0]["worker_names"], ["a", "b"])
        self.assertFalse((hb_dir / "c.json").exists())
        self.assertTrue((hb_dir / "d.json").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
