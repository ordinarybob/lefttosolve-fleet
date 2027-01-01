"""Offline behavioral tests for remote execution, slot admission, and lifecycle hardening."""
from __future__ import annotations

import ast
import base64
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
import warnings
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from lts_fleet import backend as backend_mod
from lts_fleet import daemon_ctl, lean_ops, rescue, resources, service
from lts_fleet.backend import (
    BackendHealth,
    CompileRequest,
    CompileResult,
    LocalBackend,
    VerifyRequest,
    VerifyResult,
)
from lts_fleet.backends import http_worker, ssh_offload
from lts_fleet.backends.http_worker import CompileWorkerServer, HTTPCompileBackend
from lts_fleet.backends.hybrid import HybridBackend
from lts_fleet.backends.ssh_offload import SSHCompileBackend
from lts_fleet.config import FleetConfig, backend_uses_local_compute
from lts_fleet.resources import (
    CompileSlotGate,
    HostSnapshot,
    ManagedProcResult,
    _probe_memory_windows,
    compute_budget,
    probe_host_cached,
    run_managed_subprocess,
)


def _make_cfg(ws: Path, extra: dict | None = None) -> FleetConfig:
    data: dict = {
        "schema_version": 2,
        "workspace_dir": str(ws),
        "github_handle": "tester",
        "aggressiveness": "balanced",
        "pools": [
            {
                "name": "default",
                "harness": "antigravity",
                "workers": 3,
                "worker_names": ["a", "b", "c"],
                "node_affinity": "any",
            }
        ],
        "submission": {"mode": "site", "submitters": 1, "oma_sandbox": "off"},
        "backend": {"provider": "local", "fallback_local": False},
    }
    if extra:
        data.update(extra)
    ws.mkdir(parents=True, exist_ok=True)
    cfg_path = ws / "fleet.config.json"
    cfg_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    cfg = FleetConfig(data, cfg_path)
    for d in (
        cfg.paths.claims_dir,
        cfg.paths.daemons_dir,
        cfg.paths.daemon_logs_dir,
        cfg.paths.heartbeats_dir,
        cfg.paths.handoff_dir,
        cfg.paths.fc_root,
        cfg.paths.oma_root,
        cfg.paths.oma_root / "tools",
        cfg.paths.oma_root / ".oma" / "batch",
    ):
        d.mkdir(parents=True, exist_ok=True)
    return cfg


def _mark_lake_present(fc_dir: Path, toolchain: str = "leanprover/lean4:v4.20.0\n") -> None:
    fc_dir.mkdir(parents=True, exist_ok=True)
    (fc_dir / "lakefile.lean").write_text("import Lake\nopen Lake DSL\npackage fc\n", encoding="utf-8")
    (fc_dir / "lean-toolchain").write_text(toolchain, encoding="utf-8")
    (fc_dir / ".lake" / "packages").mkdir(parents=True, exist_ok=True)


def _init_stub_oma_dir(oma_dir: Path, *, script_body: str | None = None) -> Path:
    for sub in ("tools", "proofs", "reductions", "statements", ".oma/batch"):
        (oma_dir / sub).mkdir(parents=True, exist_ok=True)
    oma_sh = oma_dir / "tools" / "oma.sh"
    body = script_body or (
        "import json, pathlib, sys\n"
        "action, pid = sys.argv[1], sys.argv[2]\n"
        "root = pathlib.Path.cwd()\n"
        "if action == 'check':\n"
        "    v = root / '.oma' / 'verdict.json'\n"
        "    v.parent.mkdir(parents=True, exist_ok=True)\n"
        "    v.write_text(json.dumps({'file': f'proofs/{pid}.lean', 'verdict': 'accepted'}), encoding='utf-8')\n"
        "sys.exit(0)\n"
    )
    oma_sh.write_text(body, encoding="utf-8")
    return oma_sh


class _TempWorkspaceTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self._tmp.name).resolve()
        self.cfg = _make_cfg(self.ws)
        self.addCleanup(self._tmp.cleanup)


class ConfigRemoteFlagTests(_TempWorkspaceTestCase):
    def test_backend_uses_local_compute_matrix_and_hybrid_state_path(self) -> None:
        cases = [
            ({}, True),
            ({"backend": {"provider": "local"}}, True),
            ({"backend": {"provider": "ssh", "fallback_local": False}}, False),
            ({"backend": {"provider": "http", "fallback_local": False}}, False),
            ({"backend": {"provider": "ssh", "fallback_local": True}}, True),
            ({"backend": {"provider": "http", "fallback_local": True}}, True),
            (
                {"backend": {"provider": "hybrid", "fallback_local": False, "nodes": [{"id": "r1", "transport": "http"}]}},
                False,
            ),
            (
                {
                    "backend": {
                        "provider": "hybrid",
                        "fallback_local": False,
                        "nodes": [{"id": "r1", "transport": "http"}, {"id": "loc", "transport": "local"}],
                    }
                },
                True,
            ),
            (
                {"backend": {"provider": "hybrid", "fallback_local": True, "nodes": [{"id": "r1", "transport": "ssh"}]}},
                True,
            ),
        ]
        for data, expected in cases:
            with self.subTest(data=data):
                self.assertEqual(backend_uses_local_compute(data), expected)

        remote_cfg = _make_cfg(
            self.ws / "remote_cfg",
            {"backend": {"provider": "ssh", "fallback_local": False}},
        )
        self.assertFalse(backend_uses_local_compute(remote_cfg))
        self.assertTrue(backend_uses_local_compute(self.cfg))
        self.assertEqual(
            self.cfg.paths.hybrid_state_file,
            self.cfg.paths.claims_dir / "hybrid_state.json",
        )


class ResourcesAndGateTests(_TempWorkspaceTestCase):
    def test_probe_host_cached_honors_monotonic_ttl_and_zero_bypass(self) -> None:
        fake_now = [100.0]
        snaps = [
            HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0),
            HostSnapshot("linux", 8, 32.0, 20.0, 12.0, 37.5),
            HostSnapshot("linux", 8, 32.0, 16.0, 16.0, 50.0),
        ]
        with mock.patch.object(resources, "_HOST_CACHE_SNAPSHOT", None), \
             mock.patch.object(resources, "_HOST_CACHE_AT", 0.0), \
             mock.patch.object(resources.time, "monotonic", side_effect=lambda: fake_now[0]), \
             mock.patch.object(resources, "probe_host", side_effect=snaps) as m_probe:
            s1 = probe_host_cached(max_age_sec=2.0)
            fake_now[0] = 101.5
            s2 = probe_host_cached(max_age_sec=2.0)
            fake_now[0] = 102.5
            s3 = probe_host_cached(max_age_sec=2.0)
            s4 = probe_host_cached(max_age_sec=0.0)
        self.assertEqual(m_probe.call_count, 3)
        self.assertIs(s1, s2)
        self.assertIs(s3, snaps[1])
        self.assertIs(s4, snaps[2])

    def test_compute_budget_monotonic_across_1_to_64_cpus(self) -> None:
        for ram_gb in (16.0, 32.0, 64.0, 128.0):
            for mode in ("quiet", "balanced", "max"):
                prev_slots = 0
                prev_workers = 0
                for cpus in range(1, 65):
                    snap = HostSnapshot("linux", cpus, ram_gb, ram_gb * 0.8, ram_gb * 0.2, 20.0)
                    b = compute_budget(mode, host=snap)
                    self.assertGreaterEqual(b.max_concurrent_compiles, prev_slots)
                    self.assertGreaterEqual(b.recommended_workers, prev_workers)
                    prev_slots = b.max_concurrent_compiles
                    prev_workers = b.recommended_workers

    def test_windows_memory_probe_returns_zero_avail_when_pagefile_exhausted(self) -> None:
        gib = 1024 ** 3

        def _fake_global_mem(stat_ptr) -> int:
            stat_obj = stat_ptr._obj
            stat_obj.ullTotalPhys = 32 * gib
            stat_obj.ullAvailPhys = 12 * gib
            stat_obj.ullTotalPageFile = 32 * gib
            stat_obj.ullAvailPageFile = 0
            return 1

        fake_kernel32 = types.SimpleNamespace(GlobalMemoryStatusEx=_fake_global_mem)
        fake_windll = types.SimpleNamespace(kernel32=fake_kernel32)
        with mock.patch.object(resources.ctypes, "windll", fake_windll, create=True):
            total_gb, avail_gb, commit_pct = _probe_memory_windows()
        self.assertAlmostEqual(total_gb, 32.0, places=2)
        self.assertEqual(avail_gb, 0.0)
        self.assertEqual(commit_pct, 100.0)

    def test_slot_gate_shipping_priority_three_slot_formula_and_worker_lock_cleanup(self) -> None:
        host = HostSnapshot("linux", 16, 64.0, 48.0, 16.0, 10.0)
        probe = lambda: host

        # 3-slot pool: 1 active shipping + 2 interactive allowed when no second shipping waiter is queued
        budget3 = compute_budget("max", host=host, overrides={"max_concurrent_compiles": 3, "ram_reserve_gb": 4.0})
        g_ship = CompileSlotGate(self.cfg, budget=budget3, label="verify:sub1", probe_fn=probe, priority="shipping")
        g_i1 = CompileSlotGate(self.cfg, budget=budget3, label="compile:a", probe_fn=probe, priority="interactive", worker="a")
        g_i2 = CompileSlotGate(self.cfg, budget=budget3, label="compile:b", probe_fn=probe, priority="interactive", worker="b")
        g_i3 = CompileSlotGate(self.cfg, budget=budget3, label="compile:c", probe_fn=probe, priority="interactive", worker="c")
        g_ship.acquire(timeout_sec=1.0, poll_sec=0.02, quiet=True)
        try:
            g_i1.acquire(timeout_sec=1.0, poll_sec=0.02, quiet=True)
            g_i2.acquire(timeout_sec=1.0, poll_sec=0.02, quiet=True)
            with self.assertRaises(TimeoutError):
                g_i3.acquire(timeout_sec=0.08, poll_sec=0.02, quiet=True)
            g_i2.release()
            g_i1.release()
        finally:
            g_ship.release()

        # max_slots == 1: older interactive ticket must yield to newer shipping ticket
        budget1 = compute_budget("max", host=host, overrides={"max_concurrent_compiles": 1, "ram_reserve_gb": 4.0})
        g_old = CompileSlotGate(self.cfg, budget=budget1, label="compile:a", probe_fn=probe, priority="interactive", worker="a")
        g_new = CompileSlotGate(self.cfg, budget=budget1, label="verify:sub1", probe_fn=probe, priority="shipping")
        now_t = time.time()
        old_tp = g_old.slots_dir / "wait_1000_1_old.ticket"
        new_tp = g_new.slots_dir / "wait_2000_2_new.ticket"
        g_old._ticket_path = old_tp
        g_new._ticket_path = new_tp
        need_gb = budget1.ram_reserve_gb + budget1.admit_floor_gb
        tickets = [
            (old_tp, {"pid": os.getpid(), "priority": "interactive", "ts": now_t - 5, "max_slots": 1, "ram_needed": need_gb}),
            (new_tp, {"pid": os.getpid(), "priority": "shipping", "ts": now_t - 1, "max_slots": 1, "ram_needed": need_gb}),
        ]
        self.assertFalse(g_old._is_my_turn(tickets, active_count=0, eff_avail=48.0, commit_ok=True))
        self.assertTrue(g_new._is_my_turn(tickets, active_count=0, eff_avail=48.0, commit_ok=True))

        # max_slots == 2 with commit pressure (bypass_slot0 at active_count == 0) still yields to shipping
        budget2 = compute_budget("max", host=host, overrides={"max_concurrent_compiles": 2, "ram_reserve_gb": 4.0})
        g_old2 = CompileSlotGate(self.cfg, budget=budget2, label="compile:a", probe_fn=probe, priority="interactive", worker="a")
        g_new2 = CompileSlotGate(self.cfg, budget=budget2, label="verify:sub1", probe_fn=probe, priority="shipping")
        g_old2._ticket_path = old_tp
        g_new2._ticket_path = new_tp
        tickets2 = [
            (old_tp, {"pid": os.getpid(), "priority": "interactive", "ts": now_t - 5, "max_slots": 2, "ram_needed": need_gb}),
            (new_tp, {"pid": os.getpid(), "priority": "shipping", "ts": now_t - 1, "max_slots": 2, "ram_needed": need_gb}),
        ]
        self.assertFalse(g_old2._is_my_turn(tickets2, active_count=0, eff_avail=48.0, commit_ok=False))
        self.assertTrue(g_new2._is_my_turn(tickets2, active_count=0, eff_avail=48.0, commit_ok=False))

        # Write error on wait ticket creation must release worker_interactive_<a>.lock
        g_fail = CompileSlotGate(self.cfg, budget=budget3, label="compile:a", probe_fn=probe, priority="interactive", worker="a")
        orig_atomic_write = resources.atomic_write_text

        def _boom_on_ticket(path: Path, text: str, **kwargs):
            if path.name.startswith("wait_"):
                raise OSError("disk full")
            return orig_atomic_write(path, text, **kwargs)

        with mock.patch.object(resources, "atomic_write_text", side_effect=_boom_on_ticket):
            with self.assertRaises(OSError):
                g_fail.acquire(timeout_sec=0.5, poll_sec=0.02, quiet=True)
        worker_lock = g_fail.slots_dir / "worker_interactive_a.lock"
        self.assertFalse(worker_lock.exists(), f"leaked worker lock: {worker_lock}")

    def test_run_managed_subprocess_joins_rss_watchdog_before_returning(self) -> None:
        events: list[str] = []
        real_thread = threading.Thread

        class _TrackingThread(real_thread):
            def join(self, timeout=None):
                events.append("join_start")
                res = super().join(timeout=timeout)
                events.append("join_done")
                return res

        with mock.patch.object(resources.threading, "Thread", _TrackingThread), \
             mock.patch.object(resources, "_win_tree_rss_mb", return_value=1.0), \
             mock.patch.object(resources, "_linux_tree_rss_mb", return_value=1.0), \
             mock.patch.object(resources, "_macos_tree_rss_mb", return_value=1.0):
            res = run_managed_subprocess(
                [sys.executable, "-c", "print('ok')"],
                timeout=10.0,
                rss_cap_mb=4096,
            )
            events.append("returned")
        self.assertEqual(res.returncode, 0)
        self.assertFalse(res.rss_exceeded)
        self.assertIn("join_done", events)
        self.assertLess(events.index("join_done"), events.index("returned"))


class LocalBackendPhase3Tests(_TempWorkspaceTestCase):
    def test_verify_checks_prerequisites_before_slot_gate_and_serializes_with_lock(self) -> None:
        oma_dir = self.ws / "oma_local"
        fc_dir = self.ws / "fc_local"
        _mark_lake_present(fc_dir)
        _init_stub_oma_dir(oma_dir)
        proof = oma_dir / "proofs" / "p1.lean"
        proof.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        be = LocalBackend(self.cfg)

        # Missing bash fails immediately without entering CompileSlotGate.acquire
        with mock.patch.object(self.cfg, "resolve_bash", return_value=None), \
             mock.patch.object(CompileSlotGate, "acquire") as m_acq:
            vr = be.verify(
                VerifyRequest(
                    submitter_name="submitter",
                    problem_id="p1",
                    proof_path=proof,
                    fc_dir=fc_dir,
                    oma_dir=oma_dir,
                    check_only=True,
                )
            )
        self.assertEqual(vr.exit_code, 127)
        m_acq.assert_not_called()

        # Missing tools/oma.sh fails immediately without entering CompileSlotGate.acquire
        empty_oma = self.ws / "empty_oma"
        empty_oma.mkdir()
        with mock.patch.object(self.cfg, "resolve_bash", return_value=sys.executable), \
             mock.patch.object(CompileSlotGate, "acquire") as m_acq:
            vr_missing = be.verify(
                VerifyRequest(
                    submitter_name="submitter",
                    problem_id="p1",
                    proof_path=proof,
                    fc_dir=fc_dir,
                    oma_dir=empty_oma,
                    check_only=True,
                )
            )
        self.assertEqual(vr_missing.exit_code, 2)
        m_acq.assert_not_called()

        # Concurrent check_only verifies on the same oma_dir execute strictly serialized and validate verdict
        state_lock = threading.Lock()
        state = {"active": 0, "max_active": 0}
        barrier = threading.Barrier(2)

        def _fake_run(cmd, **_kw):
            with state_lock:
                state["active"] += 1
                state["max_active"] = max(state["max_active"], state["active"])
            try:
                time.sleep(0.12)
                pid = cmd[-1]
                vpath = oma_dir / ".oma" / "verdict.json"
                vpath.parent.mkdir(parents=True, exist_ok=True)
                vpath.write_text(json.dumps({"file": f"proofs/{pid}.lean", "verdict": "accepted"}), encoding="utf-8")
                return ManagedProcResult(0, f"verified {pid}", "", False)
            finally:
                with state_lock:
                    state["active"] -= 1

        p2 = oma_dir / "proofs" / "p2.lean"
        p2.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        results: dict[str, VerifyResult] = {}

        def _worker(pid: str, pf: Path) -> None:
            barrier.wait(timeout=5.0)
            results[pid] = be.verify(
                VerifyRequest(
                    submitter_name="submitter",
                    problem_id=pid,
                    proof_path=pf,
                    fc_dir=fc_dir,
                    oma_dir=oma_dir,
                    check_only=True,
                )
            )

        with mock.patch.object(self.cfg, "resolve_bash", return_value=sys.executable), \
             mock.patch.object(CompileSlotGate, "acquire", return_value=0.0), \
             mock.patch.object(CompileSlotGate, "release", return_value=None), \
             mock.patch.object(backend_mod, "run_managed_subprocess", side_effect=_fake_run):
            t1 = threading.Thread(target=_worker, args=("p1", proof))
            t2 = threading.Thread(target=_worker, args=("p2", p2))
            t1.start()
            t2.start()
            t1.join(timeout=10.0)
            t2.join(timeout=10.0)

        self.assertEqual(state["max_active"], 1)
        self.assertEqual(results["p1"].exit_code, 0, results["p1"].output)
        self.assertEqual(results["p2"].exit_code, 0, results["p2"].output)

    def test_compile_retries_olean_replace_writes_trace_and_wraps_oserror(self) -> None:
        fc_dir = self.ws / "fc_compile"
        _mark_lake_present(fc_dir)
        src = fc_dir / "OMAStatements" / "S_demo.lean"
        src.parent.mkdir(parents=True, exist_ok=True)
        src.write_text("theorem demo : True := trivial\n", encoding="utf-8")
        ol_out = fc_dir / ".lake" / "build" / "lib" / "lean" / "OMAStatements" / "S_demo.olean"
        tr_out = ol_out.with_suffix(".trace")
        be = LocalBackend(self.cfg)

        # Missing lake fails before slot gate
        with mock.patch.object(self.cfg, "resolve_lake", return_value=None), \
             mock.patch.object(CompileSlotGate, "acquire") as m_acq:
            cr_no_lake = be.compile(
                CompileRequest(worker="a", file_path=src, fc_dir=fc_dir, oma_dir=self.cfg.paths.oma_root, olean_out=ol_out)
            )
        self.assertEqual(cr_no_lake.exit_code, 127)
        m_acq.assert_not_called()

        # Transient PermissionError twice on replace -> retries and succeeds with matching .trace
        seen_rss_caps: list[int] = []
        replace_calls = {"n": 0}
        real_replace = Path.replace

        def _fake_compile_proc(cmd, **kw):
            seen_rss_caps.append(int(kw.get("rss_cap_mb", 0)))
            out_idx = cmd.index("-o") + 1
            Path(cmd[out_idx]).write_bytes(b"OLEAN_BYTES_DEMO")
            return ManagedProcResult(0, "ok", "", False)

        def _flaky_replace(self_path: Path, target: Path):
            if self_path.name.startswith(f".{ol_out.name}.") and target == ol_out:
                replace_calls["n"] += 1
                if replace_calls["n"] <= 2:
                    raise PermissionError("temporary AV lock")
            return real_replace(self_path, target)

        with mock.patch.object(self.cfg, "resolve_lake", return_value="/fake/lake"), \
             mock.patch.object(CompileSlotGate, "acquire", return_value=0.0), \
             mock.patch.object(CompileSlotGate, "release", return_value=None), \
             mock.patch.object(backend_mod, "run_managed_subprocess", side_effect=_fake_compile_proc), \
             mock.patch.object(Path, "replace", _flaky_replace):
            cr_ok = be.compile(
                CompileRequest(worker="a", file_path=src, fc_dir=fc_dir, oma_dir=self.cfg.paths.oma_root, olean_out=ol_out)
            )

        self.assertEqual(cr_ok.exit_code, 0, cr_ok.output)
        self.assertEqual(replace_calls["n"], 3)
        self.assertGreater(seen_rss_caps[0], 0)
        self.assertEqual(ol_out.read_bytes(), b"OLEAN_BYTES_DEMO")
        self.assertTrue(tr_out.is_file() and tr_out.stat().st_size > 0)

        # Persistent OSError on .olean replace is wrapped into CompileResult(exit_code=1)
        def _always_fail_replace(self_path: Path, target: Path):
            if self_path.name.startswith(f".{ol_out.name}.") and target == ol_out:
                raise OSError("filesystem read-only")
            return real_replace(self_path, target)

        with mock.patch.object(self.cfg, "resolve_lake", return_value="/fake/lake"), \
             mock.patch.object(CompileSlotGate, "acquire", return_value=0.0), \
             mock.patch.object(CompileSlotGate, "release", return_value=None), \
             mock.patch.object(backend_mod, "run_managed_subprocess", side_effect=_fake_compile_proc), \
             mock.patch.object(Path, "replace", _always_fail_replace):
            cr_err = be.compile(
                CompileRequest(worker="a", file_path=src, fc_dir=fc_dir, oma_dir=self.cfg.paths.oma_root, olean_out=ol_out)
            )

        self.assertNotEqual(cr_err.exit_code, 0)
        self.assertEqual(list(ol_out.parent.glob(f".{ol_out.name}.*.tmp")), [])


class HTTPWorkerLoopbackPhase3Tests(_TempWorkspaceTestCase):
    def _start_server(self, *, max_slots: int = 2) -> tuple[CompileWorkerServer, HTTPCompileBackend, Path, Path]:
        fc_dir = self.ws / "worker_fc"
        oma_dir = self.ws / "worker_oma"
        _mark_lake_present(fc_dir)
        _init_stub_oma_dir(oma_dir)
        token = "loopback-test-token-123"
        server = CompileWorkerServer(
            ("127.0.0.1", 0),
            self.cfg,
            token=token,
            node_id="loopback-1",
            fc_dir=fc_dir,
            oma_dir=oma_dir,
            max_slots=max_slots,
            lean_threads=1,
            lean_memory_mb=4096,
        )
        srv_thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        srv_thread.start()

        def _cleanup_server() -> None:
            server.shutdown()
            server.server_close()
            srv_thread.join(timeout=5.0)

        self.addCleanup(_cleanup_server)
        port = server.server_address[1]
        client = HTTPCompileBackend(
            self.cfg,
            options={
                "url": f"http://127.0.0.1:{port}",
                "token": token,
                "retries": 0,
                "fallback_local": False,
                "health_timeout_sec": 3.0,
            },
        )
        return server, client, fc_dir, oma_dir

    def test_health_exempt_from_req_sem_saturation_not_maintenance_and_400_not_75(self) -> None:
        server, client, fc_dir, oma_dir = self._start_server(max_slots=2)
        src = self.ws / "client_proof.lean"
        src.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")

        # Exhaust all _req_sem permits; /v1/health must still answer 200 (not maintenance)
        held = 0
        while server._req_sem.acquire(blocking=False):
            held += 1
        try:
            health = client.health_check()
            self.assertTrue(health.ok, health.message)
            self.assertFalse(health.nodes[0].get("maintenance", False))

            # Saturated /v1/compile must report 503 saturation, NOT maintenance mode
            status, body, err = client._request_json(
                "POST",
                "/v1/compile",
                {"target_rel": "OMAStatements/S_x.lean", "target_b64": base64.b64encode(b"x").decode("ascii")},
                timeout_sec=5.0,
                retries=0,
            )
            self.assertEqual(status, 503)
            self.assertFalse(bool((body or {}).get("maintenance", False)))
            self.assertNotIn("maintenance", (err or "").lower())
        finally:
            for _ in range(held):
                server._req_sem.release()

        # Permanent HTTP 400 must NOT map to exit_code 75 (REMOTE_UNAVAILABLE)
        with mock.patch.object(
            client,
            "_request_json",
            return_value=(400, {"ok": False, "error": "invalid target_rel"}, "HTTP 400: invalid target_rel"),
        ):
            cr_400 = client.compile(CompileRequest(worker="a", file_path=src, fc_dir=fc_dir, oma_dir=oma_dir))
            vr_400 = client.verify(
                VerifyRequest(
                    submitter_name="submitter",
                    problem_id="p_bad",
                    proof_path=src,
                    fc_dir=fc_dir,
                    oma_dir=oma_dir,
                    check_only=True,
                )
            )
        self.assertNotEqual(cr_400.exit_code, 75)
        self.assertNotEqual(vr_400.exit_code, 75)

    def test_concurrent_verify_serialized_over_loopback(self) -> None:
        server, client, fc_dir, oma_dir = self._start_server(max_slots=2)
        trace_file = self.ws / "verify_concurrency.jsonl"
        oma_sh = oma_dir / "tools" / "oma.sh"
        oma_sh.write_text(
            "import json, pathlib, sys, time\n"
            f"logp = pathlib.Path({str(trace_file)!r})\n"
            "action, pid = sys.argv[1], sys.argv[2]\n"
            "with logp.open('a', encoding='utf-8') as f:\n"
            "    f.write(json.dumps({'ev': 'enter', 'pid': pid, 't': time.monotonic()}) + '\\n')\n"
            "time.sleep(0.15)\n"
            "if action == 'check':\n"
            "    v = pathlib.Path.cwd() / '.oma' / 'verdict.json'\n"
            "    v.parent.mkdir(parents=True, exist_ok=True)\n"
            "    v.write_text(json.dumps({'file': f'proofs/{pid}.lean', 'verdict': 'accepted'}), encoding='utf-8')\n"
            "with logp.open('a', encoding='utf-8') as f:\n"
            "    f.write(json.dumps({'ev': 'exit', 'pid': pid, 't': time.monotonic()}) + '\\n')\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        client_oma = self.ws / "client_oma"
        (client_oma / "proofs").mkdir(parents=True, exist_ok=True)
        p1 = client_oma / "proofs" / "alpha.lean"
        p2 = client_oma / "proofs" / "beta.lean"
        p1.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")
        p2.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")

        barrier = threading.Barrier(2)
        results: dict[str, VerifyResult] = {}

        def _call(pid: str, path: Path) -> None:
            barrier.wait(timeout=5.0)
            results[pid] = client.verify(
                VerifyRequest(
                    submitter_name="submitter",
                    problem_id=pid,
                    proof_path=path,
                    fc_dir=fc_dir,
                    oma_dir=client_oma,
                    check_only=True,
                )
            )

        with mock.patch.object(server.cfg, "resolve_bash", return_value=sys.executable):
            t1 = threading.Thread(target=_call, args=("alpha", p1))
            t2 = threading.Thread(target=_call, args=("beta", p2))
            t1.start()
            t2.start()
            t1.join(timeout=15.0)
            t2.join(timeout=15.0)

        self.assertEqual(results["alpha"].exit_code, 0, results["alpha"].output)
        self.assertEqual(results["beta"].exit_code, 0, results["beta"].output)
        events = [json.loads(ln) for ln in trace_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        depth = 0
        max_depth = 0
        for ev in events:
            depth += 1 if ev["ev"] == "enter" else -1
            max_depth = max(max_depth, depth)
        self.assertEqual(max_depth, 1, f"concurrent verify overlapped: {events}")

    def test_compile_orders_omastatements_before_omareductions_and_rejects_bad_olean(self) -> None:
        server, client, fc_dir, oma_dir = self._start_server(max_slots=2)
        order: list[str] = []

        def _fake_run(cmd, **_kw):
            joined = " ".join(str(c) for c in cmd)
            order.append(joined)
            if "-o" in cmd:
                Path(cmd[cmd.index("-o") + 1]).write_bytes(b"FAKE_OLEAN")
            return ManagedProcResult(0, "ok", "", False)

        stmt_b64 = base64.b64encode(b"theorem S : True := trivial\n").decode("ascii")
        red_b64 = base64.b64encode(b"import OMAStatements.S_foo\ntheorem R : True := S\n").decode("ascii")
        with mock.patch.object(self.cfg, "resolve_lake", return_value="/fake/lake"), \
             mock.patch.object(http_worker, "run_managed_subprocess", side_effect=_fake_run):
            status, body, err = client._request_json(
                "POST",
                "/v1/compile",
                {
                    "target_rel": "OMAReductions/R_foo_R2.lean",
                    "target_b64": base64.b64encode(b"import OMAReductions.R_foo_R1\ntheorem R2 : True := trivial\n").decode("ascii"),
                    "prereqs": [
                        {"rel": "OMAReductions/R_foo_R1.lean", "b64": red_b64},
                        {"rel": "OMAStatements/S_foo.lean", "b64": stmt_b64},
                    ],
                },
                timeout_sec=10.0,
                retries=0,
            )
        self.assertEqual(status, 200, err)
        self.assertEqual((body or {}).get("exit_code"), 0, body)
        stmt_idx = next(i for i, c in enumerate(order) if "S_foo.lean" in c)
        red_idx = next(i for i, c in enumerate(order) if "R_foo_R1.lean" in c)
        self.assertLess(stmt_idx, red_idx, f"wrong compile order: {order}")

        # Bad base64 and over-cap .olean payload must return non-zero exit code (not silent 0)
        src = self.ws / "ol_src.lean"
        src.write_text("theorem t : True := trivial\n", encoding="utf-8")
        ol_out = self.ws / "out.olean"
        with mock.patch.object(
            client,
            "_request_json",
            return_value=(200, {"exit_code": 0, "output": "", "olean_b64": "!!!not-base64!!!"}, ""),
        ):
            cr_bad_b64 = client.compile(
                CompileRequest(worker="a", file_path=src, fc_dir=fc_dir, oma_dir=oma_dir, olean_out=ol_out)
            )
        self.assertNotEqual(cr_bad_b64.exit_code, 0)

        oversized_b64 = base64.b64encode(b"x" * (16 * 1024 * 1024 + 16)).decode("ascii")
        with mock.patch.object(
            client,
            "_request_json",
            return_value=(200, {"exit_code": 0, "output": "", "olean_b64": oversized_b64}, ""),
        ):
            cr_big = client.compile(
                CompileRequest(worker="a", file_path=src, fc_dir=fc_dir, oma_dir=oma_dir, olean_out=ol_out)
            )
        self.assertNotEqual(cr_big.exit_code, 0)


class HybridBackendPhase3Tests(_TempWorkspaceTestCase):
    def _build_hybrid_cfg(self, nodes: list[dict], *, fallback_local: bool = False) -> FleetConfig:
        return _make_cfg(
            self.ws / f"hyb_{time.time_ns()}",
            {
                "backend": {
                    "provider": "hybrid",
                    "fallback_local": fallback_local,
                    "nodes": nodes,
                }
            },
        )

    def test_prefers_remote_over_local_persists_cooldown_and_skips_malformed_node(self) -> None:
        cfg = self._build_hybrid_cfg(
            [
                {"id": "bad-node", "transport": "ssh", "ram_gb": "not-a-float"},
                {"id": "remote-1", "transport": "http", "url": "http://127.0.0.1:9", "token": "t", "tags": ["compile", "verify"]},
                {"id": "local", "transport": "local", "tags": ["default"]},
            ]
        )
        fc_dir = cfg.paths.fc_root
        _mark_lake_present(fc_dir)
        src = fc_dir / "t.lean"
        src.write_text("theorem t : True := trivial\n", encoding="utf-8")

        be = HybridBackend(cfg)
        node_ids = [n.node_id for n in be._nodes]
        self.assertNotIn("bad-node", node_ids)
        self.assertIn("remote-1", node_ids)
        self.assertIn("local", node_ids)

        remote_entry = next(n for n in be._nodes if n.node_id == "remote-1")
        local_entry = next(n for n in be._nodes if n.node_id == "local")

        # Healthy remote is preferred over local under node_affinity="any"
        with mock.patch.object(
            remote_entry.backend,
            "compile",
            return_value=CompileResult(0, 0.1, 0.0, "remote ok", [], "http", "remote-1"),
        ) as m_rem, mock.patch.object(
            local_entry.backend,
            "compile",
            side_effect=AssertionError("local should not run while remote is healthy"),
        ):
            cr = be.compile(CompileRequest(worker="a", file_path=src, fc_dir=fc_dir, oma_dir=cfg.paths.oma_root))
        self.assertEqual(cr.exit_code, 0)
        self.assertEqual(cr.node_id, "remote-1")
        m_rem.assert_called_once()

        # Remote failure persists cooldown to claims/hybrid_state.json; fresh instance skips it
        with mock.patch.object(
            remote_entry.backend,
            "compile",
            return_value=CompileResult(75, 0.1, 0.0, "REMOTE_UNAVAILABLE: down", [], "http", "remote-1"),
        ), mock.patch.object(
            local_entry.backend,
            "compile",
            return_value=CompileResult(0, 0.1, 0.0, "local fallback ok", [], "local", "local"),
        ):
            cr_fail = be.compile(CompileRequest(worker="a", file_path=src, fc_dir=fc_dir, oma_dir=cfg.paths.oma_root))
        self.assertEqual(cr_fail.exit_code, 0)
        self.assertEqual(cr_fail.node_id, "local")
        self.assertTrue(cfg.paths.hybrid_state_file.is_file())

        be_fresh = HybridBackend(cfg)
        fresh_remote = next(n for n in be_fresh._nodes if n.node_id == "remote-1")
        fresh_local = next(n for n in be_fresh._nodes if n.node_id == "local")
        with mock.patch.object(
            fresh_remote.backend,
            "compile",
            side_effect=AssertionError("cooled-down remote must be skipped by fresh HybridBackend"),
        ), mock.patch.object(
            fresh_local.backend,
            "compile",
            return_value=CompileResult(0, 0.1, 0.0, "local ok", [], "local", "local"),
        ):
            cr_fresh = be_fresh.compile(CompileRequest(worker="a", file_path=src, fc_dir=fc_dir, oma_dir=cfg.paths.oma_root))
        self.assertEqual(cr_fresh.exit_code, 0)
        self.assertEqual(cr_fresh.node_id, "local")

    def test_enforces_verify_tags_and_fails_over_on_127_75_and_124_slot_wait_timeout(self) -> None:
        cfg = self._build_hybrid_cfg(
            [
                {"id": "compile-only", "transport": "http", "url": "http://127.0.0.1:9", "token": "t", "tags": ["compile"]},
                {"id": "local", "transport": "local", "tags": ["default"]},
            ]
        )
        fc_dir = cfg.paths.fc_root
        _mark_lake_present(fc_dir)
        proof = cfg.paths.oma_root / "proofs" / "p1.lean"
        proof.parent.mkdir(parents=True, exist_ok=True)
        proof.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")

        be = HybridBackend(cfg)
        c_only = next(n for n in be._nodes if n.node_id == "compile-only")
        loc = next(n for n in be._nodes if n.node_id == "local")
        with mock.patch.object(
            c_only.backend,
            "verify",
            side_effect=AssertionError("compile-only remote must never receive verify()"),
        ), mock.patch.object(
            loc.backend,
            "verify",
            return_value=VerifyResult(0, 0.1, 0.0, "verified locally", "local", "local"),
        ) as m_loc_v:
            vr = be.verify(
                VerifyRequest(
                    submitter_name="submitter",
                    problem_id="p1",
                    proof_path=proof,
                    fc_dir=fc_dir,
                    oma_dir=cfg.paths.oma_root,
                    check_only=True,
                )
            )
        self.assertEqual(vr.exit_code, 0)
        self.assertEqual(vr.node_id, "local")
        m_loc_v.assert_called_once()

        for rc, msg in (
            (127, "ERROR: remote lake not found"),
            (75, "REMOTE_UNAVAILABLE: connection reset"),
            (124, "SLOT_WAIT_TIMEOUT: all remote slots busy"),
        ):
            with self.subTest(rc=rc):
                cfg_f = self._build_hybrid_cfg(
                    [
                        {"id": "r1", "transport": "http", "url": "http://127.0.0.1:9", "token": "t", "tags": ["compile"]},
                        {"id": "r2", "transport": "http", "url": "http://127.0.0.1:10", "token": "t", "tags": ["compile"]},
                    ]
                )
                be_f = HybridBackend(cfg_f)
                r1, r2 = be_f._nodes[0], be_f._nodes[1]
                with mock.patch.object(
                    r1.backend,
                    "compile",
                    return_value=CompileResult(rc, 0.1, 0.0, msg, [], "http", "r1"),
                ), mock.patch.object(
                    r2.backend,
                    "compile",
                    return_value=CompileResult(0, 0.1, 0.0, "r2 ok", [], "http", "r2"),
                ):
                    cr = be_f.compile(CompileRequest(worker="a", file_path=proof, fc_dir=fc_dir, oma_dir=cfg_f.paths.oma_root))
                self.assertEqual(cr.exit_code, 0)
                self.assertEqual(cr.node_id, "r2")


class SSHDriverPhase3Tests(_TempWorkspaceTestCase):
    def _exec_driver(self, payload: dict, run_watched_fn, *, fcntl_override: object = ...) -> dict:
        import types

        ns: dict = {
            "__name__": "_ssh_driver_test",
            "PAYLOAD_JSON": json.dumps(payload),
        }
        exec(compile(ssh_offload._REMOTE_SSH_DRIVER, "<remote_ssh_driver>", "exec"), ns)
        if fcntl_override is ...:
            if ns.get("fcntl") is None:
                ns["fcntl"] = types.SimpleNamespace(
                    LOCK_EX=2,
                    LOCK_NB=4,
                    LOCK_UN=8,
                    flock=lambda _fd, _op: None,
                )
        else:
            ns["fcntl"] = fcntl_override
        ns["run_watched"] = run_watched_fn
        buf = io.StringIO()
        real_os = ns["os"]

        class _FakeOs:
            name = "posix"

            @staticmethod
            def kill(*_args, **_kwargs):
                raise AssertionError("os.kill must not be invoked on Windows")

            def __getattr__(self, attr: str):
                return getattr(real_os, attr)

        with (
            mock.patch.object(ns["shutil"], "which", side_effect=lambda name, path=None: sys.executable if name in ("lake", "bash", "git") else None),
            mock.patch.object(ns["sys"], "platform", "linux"),
            mock.patch.dict(ns, {"os": _FakeOs()}),
            contextlib.redirect_stdout(buf),
        ):
            ns["main"]()
        sentinel = ns["SENTINEL"]
        lines = [ln for ln in buf.getvalue().splitlines() if ln.startswith(sentinel)]
        self.assertTrue(lines, f"missing sentinel in output: {buf.getvalue()!r}")
        return json.loads(lines[-1][len(sentinel):])

    def test_remote_ssh_driver_parses_and_runs_compile_and_verify_with_statement_ordering(self) -> None:
        ast.parse(ssh_offload._REMOTE_SSH_DRIVER)

        fc_dir = self.ws / "ssh_fc"
        oma_dir = self.ws / "ssh_oma"
        _mark_lake_present(fc_dir)
        _init_stub_oma_dir(oma_dir)

        seen_compile_cmds: list[str] = []

        def _fake_compile_watched(cmd, _cwd, _env, _timeout, _ppid, **_kw):
            seen_compile_cmds.append(" ".join(str(c) for c in cmd))
            if "-o" in cmd:
                Path(cmd[cmd.index("-o") + 1]).write_bytes(b"SSH_OLEAN")
            return 0, "ok"

        stmt_b64 = base64.b64encode(b"theorem S : True := trivial\n").decode("ascii")
        red_b64 = base64.b64encode(b"import OMAStatements.S_bar\ntheorem R : True := S\n").decode("ascii")
        # Fail closed when POSIX fcntl is unavailable
        no_fcntl = self._exec_driver(
            {
                "action": "compile",
                "remote_fc_dir": str(fc_dir),
                "remote_oma_dir": str(oma_dir),
                "target_rel": "OMAReductions/R_bar_R2.lean",
                "target_b64": base64.b64encode(b"theorem R2 : True := trivial\n").decode("ascii"),
                "prereqs": [],
                "worker": "a",
            },
            _fake_compile_watched,
            fcntl_override=None,
        )
        self.assertEqual(no_fcntl["exit_code"], 2)
        self.assertIn("fcntl", no_fcntl["output"].lower())

        compile_res = self._exec_driver(
            {
                "action": "compile",
                "remote_fc_dir": str(fc_dir),
                "remote_oma_dir": str(oma_dir),
                "target_rel": "OMAReductions/R_bar_R2.lean",
                "target_b64": base64.b64encode(b"import OMAReductions.R_bar_R1\ntheorem R2 : True := trivial\n").decode("ascii"),
                "prereqs": [
                    {"rel": "OMAReductions/R_bar_R1.lean", "b64": red_b64},
                    {"rel": "OMAStatements/S_bar.lean", "b64": stmt_b64},
                ],
                "worker": "a",
            },
            _fake_compile_watched,
        )
        self.assertEqual(compile_res["exit_code"], 0, compile_res)
        s_idx = next(i for i, c in enumerate(seen_compile_cmds) if "S_bar.lean" in c)
        r_idx = next(i for i, c in enumerate(seen_compile_cmds) if "R_bar_R1.lean" in c)
        self.assertLess(s_idx, r_idx, f"wrong compile order: {seen_compile_cmds}")

        seen_verify_cmds: list[str] = []

        def _fake_verify_watched(cmd, cwd, _env, _timeout, _ppid, **_kw):
            seen_verify_cmds.append(" ".join(str(c) for c in cmd))
            if "-o" in cmd:
                Path(cmd[cmd.index("-o") + 1]).write_bytes(b"SSH_OLEAN")
            elif len(cmd) >= 4 and cmd[2] == "check":
                pid = cmd[3]
                vp = Path(cwd) / ".oma" / "verdict.json"
                vp.parent.mkdir(parents=True, exist_ok=True)
                vp.write_text(json.dumps({"file": f"proofs/{pid}.lean", "verdict": "accepted"}), encoding="utf-8")
            return 0, "ok"

        verify_fc = self.ws / "ssh_fc_verify"
        _mark_lake_present(verify_fc)
        verify_res = self._exec_driver(
            {
                "action": "verify",
                "remote_fc_dir": str(verify_fc),
                "remote_oma_dir": str(oma_dir),
                "problem_id": "bar",
                "target_rel": "proofs/bar.lean",
                "target_b64": base64.b64encode(b"theorem OMA.solution : True := trivial\n").decode("ascii"),
                "prereqs": [
                    {"rel": "OMAReductions/R_bar_R1.lean", "b64": red_b64},
                    {"rel": "OMAStatements/S_bar.lean", "b64": stmt_b64},
                ],
                "check_only": True,
            },
            _fake_verify_watched,
        )
        self.assertEqual(verify_res["exit_code"], 0, verify_res)
        self.assertTrue(any("oma.sh check bar" in c for c in seen_verify_cmds), seen_verify_cmds)
        self.assertTrue((verify_fc / "OMAStatements" / "S_bar.lean").is_file())
        self.assertTrue((verify_fc / "OMAReductions" / "R_bar_R1.lean").is_file())
        # Also verify order_prereq_rels placed OMAStatements before OMAReductions in verify action
        v_s_mtime = (verify_fc / "OMAStatements" / "S_bar.lean").stat().st_mtime_ns
        v_r_mtime = (verify_fc / "OMAReductions" / "R_bar_R1.lean").stat().st_mtime_ns
        self.assertLessEqual(v_s_mtime, v_r_mtime)

    def test_remote_root_alias_warning_and_windows_target_rejection(self) -> None:
        err_buf = io.StringIO()
        with warnings.catch_warnings(record=True) as caught, contextlib.redirect_stderr(err_buf):
            warnings.simplefilter("always")
            be = SSHCompileBackend(
                self.cfg,
                node_cfg={"id": "alias-node", "host": "example.invalid", "remote_root": "/opt/lts"},
            )
        joined = err_buf.getvalue() + " " + " ".join(str(w.message) for w in caught)
        self.assertIn("remote_root", joined)

        win_probe = f"{ssh_offload._HEALTH_SENTINEL}" + json.dumps(
            {
                "os": "win32",
                "arch": "x86_64",
                "cores": 8,
                "ram_gb": 32.0,
                "lake": True,
                "fc_ok": True,
                "toolchain_sha256": "",
                "active_slots": 0,
            }
        ) + "\n"
        with mock.patch.object(
            ssh_offload.subprocess,
            "run",
            return_value=subprocess.CompletedProcess(["ssh"], 0, stdout=win_probe.encode("utf-8"), stderr=b""),
        ):
            health = be.health_check()
        self.assertFalse(health.ok)
        msg_l = health.message.lower()
        self.assertTrue("paired helper" in msg_l or "http" in msg_l, health.message)

    def test_offline_check_only_flags_and_remote_catalog_sync(self) -> None:
        import hashlib
        import zlib
        from lts_fleet.backends.http_worker import HTTPCompileBackend
        from lts_fleet.backends.hybrid import HybridBackend

        self.assertIs(SSHCompileBackend.offline_check_only_verify, True)
        self.assertIs(HTTPCompileBackend.offline_check_only_verify, True)

        local_only_cfg = _make_cfg(self.ws / "hyb_local")
        local_only_cfg.data["backend"] = {
            "provider": "hybrid",
            "fallback_local": True,
            "nodes": [{"id": "local", "transport": "local", "tags": ["default"]}],
            "options": {},
        }
        self.assertIs(HybridBackend(local_only_cfg).offline_check_only_verify, False)

        rem_cfg = _make_cfg(self.ws / "hyb_remote")
        rem_cfg.data["backend"] = {
            "provider": "hybrid",
            "fallback_local": False,
            "nodes": [{"id": "s1", "transport": "ssh", "host": "build.example.invalid", "remote_fc_dir": "/opt/fc"}],
            "options": {},
        }
        self.assertIs(HybridBackend(rem_cfg).offline_check_only_verify, True)

        cat_oma = self.ws / "ssh_cat_oma"
        (cat_oma / "tools").mkdir(parents=True, exist_ok=True)
        (cat_oma / "tools" / "oma.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        (cat_oma / "data").mkdir(parents=True, exist_ok=True)
        cat_dst = cat_oma / "data" / "catalog.json"
        cat_dst.write_text('{"problems":{"old":1}}', encoding="utf-8")
        cat_fc = self.ws / "ssh_cat_fc"
        _mark_lake_present(cat_fc)

        new_cat = b'{"problems":{"fresh":2}}'
        new_sha = hashlib.sha256(new_cat).hexdigest()
        new_gz_b64 = base64.b64encode(zlib.compress(new_cat, level=6)).decode("ascii")

        def _fake_ok(cmd, cwd, env, timeout_sec, orig_ppid, rss_cap_mb=0, nice_inc=0):
            if "oma.sh" in " ".join(cmd):
                vp = cat_oma / ".oma" / "verdict.json"
                vp.parent.mkdir(parents=True, exist_ok=True)
                vp.write_text(json.dumps({"file": "proofs/catp.lean", "verdict": "accepted"}), encoding="utf-8")
            return 0, "ok"

        res_upd = self._exec_driver(
            {
                "action": "verify",
                "remote_fc_dir": str(cat_fc),
                "remote_oma_dir": str(cat_oma),
                "problem_id": "catp",
                "target_rel": "proofs/catp.lean",
                "target_b64": base64.b64encode(b"theorem OMA.solution : True := trivial\n").decode("ascii"),
                "prereqs": [],
                "check_only": True,
                "catalog_sha256": new_sha,
                "catalog_gz_b64": new_gz_b64,
            },
            _fake_ok,
        )
        self.assertEqual(res_upd["exit_code"], 0, res_upd)
        self.assertEqual(cat_dst.read_bytes(), new_cat)

        bad_gz_b64 = base64.b64encode(zlib.compress(b'{"wrong":true}', level=6)).decode("ascii")
        res_bad = self._exec_driver(
            {
                "action": "verify",
                "remote_fc_dir": str(cat_fc),
                "remote_oma_dir": str(cat_oma),
                "problem_id": "catp",
                "target_rel": "proofs/catp.lean",
                "target_b64": base64.b64encode(b"theorem OMA.solution : True := trivial\n").decode("ascii"),
                "prereqs": [],
                "check_only": True,
                "catalog_sha256": "0" * 64,
                "catalog_gz_b64": bad_gz_b64,
            },
            _fake_ok,
        )
        self.assertNotEqual(res_bad["exit_code"], 0)
        self.assertEqual(cat_dst.read_bytes(), new_cat)

    def test_verify_data_files_sync_validation_and_longtail_retry(self) -> None:
        import gzip
        import hashlib
        import zlib
        from lts_fleet.backend import VerifyRequest
        from lts_fleet.backends import (
            CompileWorkerServer,
            HTTPCompileBackend,
            SSHCompileBackend,
            _collect_verify_data_files,
            sync_verify_data_files,
        )

        cat_oma = self.ws / "df_oma"
        (cat_oma / "tools").mkdir(parents=True, exist_ok=True)
        (cat_oma / "tools" / "oma.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        data_dir = cat_oma / "data"
        data_dir.mkdir(parents=True, exist_ok=True)
        cat_fc = self.ws / "df_fc"
        _mark_lake_present(cat_fc)

        extra_bytes = b'{"problems":[{"id":"ext-1"}]}'
        twins_bytes = b'{"pairs":[["a","b"]]}'
        extra2_bytes = b'{"rows":[["oeis-a229005","title"]]}'
        gz_buf = io.BytesIO()
        with gzip.GzipFile(fileobj=gz_buf, mode="wb") as gz_out:
            gz_out.write(b'{"rows":[["12345","mo"]]}')
        extra3_bytes = gz_buf.getvalue()

        def _entry(name: str, raw: bytes, enc: str = "zlib", sha: str | None = None) -> dict[str, str]:
            payload = raw if enc == "raw" else zlib.compress(raw, level=6)
            return {
                "name": name,
                "sha256": hashlib.sha256(raw).hexdigest() if sha is None else sha,
                "encoding": enc,
                "b64": base64.b64encode(payload).decode("ascii"),
            }

        def _fake_ok(cmd, cwd, env, timeout_sec, orig_ppid, rss_cap_mb=0, nice_inc=0):
            if "oma.sh" in " ".join(cmd):
                vp = cat_oma / ".oma" / "verdict.json"
                vp.parent.mkdir(parents=True, exist_ok=True)
                vp.write_text(json.dumps({"file": "proofs/oeis-a229005.R2.H1.lean", "verdict": "accepted"}), encoding="utf-8")
            return 0, "ok"

        base_req = {
            "action": "verify",
            "remote_fc_dir": str(cat_fc),
            "remote_oma_dir": str(cat_oma),
            "problem_id": "oeis-a229005.R2.H1",
            "target_rel": "proofs/oeis-a229005.R2.H1.lean",
            "target_b64": base64.b64encode(b"theorem OMA.solution : True := trivial\n").decode("ascii"),
            "prereqs": [],
            "check_only": True,
        }
        good_entries = [
            _entry("extra.json", extra_bytes),
            _entry("twins.json", twins_bytes),
            _entry("extra2.json", extra2_bytes),
            _entry("extra3.json.gz", extra3_bytes, enc="raw"),
        ]
        res_ok = self._exec_driver({**base_req, "data_files": good_entries}, _fake_ok)
        self.assertEqual(res_ok["exit_code"], 0, res_ok)
        self.assertEqual((data_dir / "extra.json").read_bytes(), extra_bytes)
        self.assertEqual((data_dir / "twins.json").read_bytes(), twins_bytes)
        self.assertEqual((data_dir / "extra2.json").read_bytes(), extra2_bytes)
        self.assertEqual((data_dir / "extra3.json.gz").read_bytes(), extra3_bytes)

        # Matching SHA-256 skips rewriting (preserves mtime)
        mtime_before = (data_dir / "extra.json").stat().st_mtime_ns
        res_skip = self._exec_driver(
            {**base_req, "data_files": [_entry("extra.json", extra_bytes)]},
            _fake_ok,
        )
        self.assertEqual(res_skip["exit_code"], 0, res_skip)
        self.assertEqual((data_dir / "extra.json").stat().st_mtime_ns, mtime_before)

        # Reject disallowed names, SHA mismatch, and invalid JSON
        for bad in (
            [_entry("../evil.json", extra_bytes)],
            [_entry("other.json", extra_bytes)],
            [_entry("extra.json", extra_bytes, sha="0" * 64)],
            [_entry("extra.json", b'{"wrong":true}')],
        ):
            res_bad = self._exec_driver({**base_req, "data_files": bad}, _fake_ok)
            self.assertNotEqual(res_bad["exit_code"], 0, bad)
            with self.assertRaises(ValueError):
                sync_verify_data_files(cat_oma, bad)

        # Build local source oma_dir for SSH/HTTP retry tests
        src_oma = self.ws / "src_df_oma"
        (src_oma / "data").mkdir(parents=True, exist_ok=True)
        (src_oma / "data" / "extra.json").write_bytes(extra_bytes)
        (src_oma / "data" / "extra2.json").write_bytes(extra2_bytes)
        (src_oma / "data" / "extra3.json.gz").write_bytes(extra3_bytes)
        (src_oma / "proofs").mkdir(parents=True, exist_ok=True)
        proof_p = src_oma / "proofs" / "oeis-a229005.R2.H1.lean"
        proof_p.write_text("theorem OMA.solution : True := trivial\n", encoding="utf-8")

        base_collected = _collect_verify_data_files(src_oma, include_longtail=False, problem_id="oeis-a229005.R2.H1")
        self.assertEqual([e["name"] for e in base_collected], ["extra.json"])
        lt_collected = _collect_verify_data_files(src_oma, include_longtail=True, problem_id="oeis-a229005.R2.H1")
        self.assertEqual([e["name"] for e in lt_collected], ["extra.json", "extra2.json"])
        mo_collected = _collect_verify_data_files(src_oma, include_longtail=True, problem_id="mo-12345.R1.H1")
        self.assertEqual([e["name"] for e in mo_collected], ["extra.json", "extra3.json.gz"])

        # SSHCompileBackend retries ONCE with extra2.json on missing-index lint rejection
        ssh_be = SSHCompileBackend(
            self.cfg,
            {"id": "s-df", "host": "build.example.invalid", "remote_fc_dir": str(cat_fc), "fallback_local": False},
        )
        seen_ssh: list[list[str]] = []

        def _fake_ssh_invoke(bundle, timeout_sec, retries=None):
            seen_ssh.append([e["name"] for e in bundle.get("data_files", [])])
            if len(seen_ssh) == 1:
                return {
                    "exit_code": 1,
                    "output": "REJECTED: lint: reductions/oeis-a229005.R2.lean does not declare H1: check the target step",
                }, ""
            return {"exit_code": 0, "output": "ok", "transfer_batch": None}, ""

        with mock.patch.object(ssh_be, "_invoke_remote_bundle", side_effect=_fake_ssh_invoke):
            vr = ssh_be.verify(
                VerifyRequest(
                    submitter_name="submitter",
                    problem_id="oeis-a229005.R2.H1",
                    proof_path=proof_p,
                    oma_dir=src_oma,
                    fc_dir=cat_fc,
                    check_only=True,
                )
            )
        self.assertEqual(vr.exit_code, 0)
        self.assertEqual(seen_ssh, [["extra.json"], ["extra.json", "extra2.json"]])

        # Normal Lean compile failure does NOT trigger long-tail retry
        seen_ssh.clear()
        with mock.patch.object(
            ssh_be,
            "_invoke_remote_bundle",
            side_effect=lambda b, timeout_sec, retries=None: (
                seen_ssh.append([e["name"] for e in b.get("data_files", [])])
                or ({"exit_code": 1, "output": "proofs/oeis-a229005.R2.H1.lean:10:2: error: type mismatch"}, "")
            ),
        ):
            vr2 = ssh_be.verify(
                VerifyRequest(
                    submitter_name="submitter",
                    problem_id="oeis-a229005.R2.H1",
                    proof_path=proof_p,
                    oma_dir=src_oma,
                    fc_dir=cat_fc,
                    check_only=True,
                )
            )
        self.assertEqual(vr2.exit_code, 1)
        self.assertEqual(seen_ssh, [["extra.json"]])

        # HTTPCompileBackend retries ONCE with extra2.json on missing-index lint rejection
        http_be = HTTPCompileBackend(
            self.cfg,
            {"id": "h-df", "url": "http://127.0.0.1:9999", "allow_insecure_http": True, "fallback_local": False},
        )
        seen_http: list[list[str]] = []

        def _fake_http_req(method, route, payload=None, timeout_sec=30.0, retries=None):
            seen_http.append([e["name"] for e in (payload or {}).get("data_files", [])])
            if len(seen_http) == 1:
                return (
                    200,
                    {
                        "exit_code": 1,
                        "output": "REJECTED: lint: reductions/oeis-a229005.R2.lean does not declare H1: check the target step",
                    },
                    "",
                )
            return 200, {"exit_code": 0, "output": "ok", "transfer_batch": None}, ""

        with mock.patch.object(http_be, "_request_json", side_effect=_fake_http_req):
            hvr = http_be.verify(
                VerifyRequest(
                    submitter_name="submitter",
                    problem_id="oeis-a229005.R2.H1",
                    proof_path=proof_p,
                    oma_dir=src_oma,
                    fc_dir=cat_fc,
                    check_only=True,
                )
            )
        self.assertEqual(hvr.exit_code, 0)
        self.assertEqual(seen_http, [["extra.json"], ["extra.json", "extra2.json"]])

        # CompileWorkerServer.handle_verify syncs valid data_files and rejects disallowed names
        srv_oma = self.ws / "http_srv_oma"
        (srv_oma / "tools").mkdir(parents=True, exist_ok=True)
        (srv_oma / "tools" / "oma.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        (srv_oma / "data").mkdir(parents=True, exist_ok=True)
        srv = CompileWorkerServer(("127.0.0.1", 0), self.cfg, fc_dir=cat_fc, oma_dir=srv_oma, token="tok-test")
        try:
            with mock.patch.object(srv, "_run_tracked_subprocess") as mp:
                def _fake_sub(*a, **kw):
                    vp = srv_oma / ".oma" / "verdict.json"
                    vp.parent.mkdir(parents=True, exist_ok=True)
                    vp.write_text(json.dumps({"file": "proofs/oeis-a229005.R2.H1.lean", "verdict": "accepted"}), encoding="utf-8")
                    return mock.Mock(returncode=0, stdout="ok", stderr="", timed_out=False)

                mp.side_effect = _fake_sub
                good_resp = srv.handle_verify(
                    {
                        "problem_id": "oeis-a229005.R2.H1",
                        "target_rel": "proofs/oeis-a229005.R2.H1.lean",
                        "target_b64": base64.b64encode(b"theorem OMA.solution : True := trivial\n").decode("ascii"),
                        "prereqs": [],
                        "check_only": True,
                        "data_files": [_entry("extra2.json", extra2_bytes)],
                    }
                )
                self.assertEqual(good_resp["exit_code"], 0, good_resp)
                self.assertEqual((srv_oma / "data" / "extra2.json").read_bytes(), extra2_bytes)

                bad_resp = srv.handle_verify(
                    {
                        "problem_id": "oeis-a229005.R2.H1",
                        "target_rel": "proofs/oeis-a229005.R2.H1.lean",
                        "target_b64": base64.b64encode(b"theorem OMA.solution : True := trivial\n").decode("ascii"),
                        "prereqs": [],
                        "check_only": True,
                        "data_files": [_entry("../evil.json", extra_bytes)],
                    }
                )
                self.assertEqual(bad_resp["exit_code"], 2, bad_resp)
                self.assertIn("data_files", bad_resp["output"])
        finally:
            srv.server_close()


class DaemonCtlPhase3Tests(_TempWorkspaceTestCase):
    def test_down_fleet_reports_external_running_and_handles_corrupt_pid_records(self) -> None:
        # Foreground external daemon lock with no managed JSON record must report external_running / ok=False
        ext_lock = self.cfg.paths.heartbeats_dir / "refresher.lock"
        ext_lock.write_text(
            json.dumps({"pid": 424242, "boot_id": "test-boot", "proc_start": "12345"}),
            encoding="utf-8",
        )
        with mock.patch.object(daemon_ctl, "lock_owner_is_alive", return_value=True):
            dn = daemon_ctl.down_fleet(self.cfg, only="refresher", timeout_sec=1.0)
        self.assertFalse(dn["ok"], dn)
        ref_rows = [d for d in dn["daemons"] if d["name"] == "refresher"]
        self.assertEqual(len(ref_rows), 1)
        self.assertEqual(ref_rows[0]["status"], "external_running")
        self.assertTrue(ref_rows[0].get("external"))
        ext_lock.unlink(missing_ok=True)

        # Corrupt non-int pid records must never crash daemon_status or down_fleet
        rec_path = self.cfg.paths.daemons_dir / "refresher.json"
        for bad_pid in ("bad", True, -5, []):
            rec_path.write_text(json.dumps({"pid": bad_pid, "name": "refresher", "kind": "refresher"}), encoding="utf-8")
            st = daemon_ctl.daemon_status(self.cfg)
            self.assertIsInstance(st, dict)
            dn_bad = daemon_ctl.down_fleet(self.cfg, only="refresher", timeout_sec=1.0)
            self.assertIsInstance(dn_bad, dict)

    def test_tail_log_lines_reads_bounded_eof_without_read_bytes(self) -> None:
        log_path = self.cfg.paths.daemon_logs_dir / "big.log"
        padding = ("padding line " * 8 + "\n") * 700
        log_path.write_text(padding + "tail-1\ntail-2\ntail-3\n", encoding="utf-8")
        self.assertGreater(log_path.stat().st_size, 16384)
        with mock.patch.object(Path, "read_bytes", side_effect=AssertionError("must seek from EOF instead of read_bytes")):
            lines = daemon_ctl._tail_log_lines(log_path, max_lines=3)
        self.assertEqual(lines, ["tail-1", "tail-2", "tail-3"])


class LeanOpsAndRescuePhase3Tests(_TempWorkspaceTestCase):
    def test_fc_import_regex_rejects_separators_and_drive_colons_in_guillemets(self) -> None:
        sample = self.ws / "imports.lean"
        sample.write_text(
            "\n".join(
                [
                    "import FormalConjectures.ErdosProblems.«1182»",
                    "import FormalConjectures.«/tmp/evil»",
                    "import FormalConjectures.«a\\b»",
                    "import FormalConjectures.«C:/Windows/foo»",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        mods = lean_ops._extract_fc_modules([sample])
        self.assertEqual(mods, ["FormalConjectures.ErdosProblems.«1182»"])
        for bad in (
            "import FormalConjectures.«/tmp/evil»",
            "import FormalConjectures.«a\\b»",
            "import FormalConjectures.«C:/Windows/foo»",
        ):
            self.assertIsNone(lean_ops._FC_IMPORT_RE.search(bad), bad)

    def test_claim_rescue_bundle_mutual_exclusion_across_two_threads(self) -> None:
        for idx in range(8):
            pid = f"rescue_{idx}"
            draft = self.ws / f"{pid}.lean"
            draft.write_text(
                "lemma helper1 : True := trivial\ntheorem OMA.solution : True := sorry\n",
                encoding="utf-8",
            )
            created = rescue.create_rescue_bundle(self.cfg, "a", pid, draft, reason="stuck")
            self.assertTrue(created.get("ok"), created)
            barrier = threading.Barrier(2)
            results: list[dict | None] = []
            res_lock = threading.Lock()

            def _try_claim(worker: str) -> None:
                barrier.wait(timeout=5.0)
                claimed = rescue.claim_rescue_bundle(self.cfg, worker, pid)
                with res_lock:
                    results.append(claimed)

            t1 = threading.Thread(target=_try_claim, args=("b",))
            t2 = threading.Thread(target=_try_claim, args=("c",))
            t1.start()
            t2.start()
            t1.join(timeout=10.0)
            t2.join(timeout=10.0)
            winners = [r for r in results if r is not None]
            self.assertEqual(len(winners), 1, f"expected exactly 1 winner for {pid}, got {len(winners)}")

    def test_index_track_upstream_statement_surfaces_git_add_failure(self) -> None:
        oma_dir = self.ws / "oma_git"
        (oma_dir / ".git").mkdir(parents=True, exist_ok=True)
        stmt = oma_dir / "statements" / "demo1.lean"
        stmt.parent.mkdir(parents=True, exist_ok=True)
        stmt.write_text("theorem stmt : True := trivial\n", encoding="utf-8")

        for fail_res in (
            ManagedProcResult(128, "", "fatal: Unable to create '.git/index.lock': File exists.", False),
            ManagedProcResult(124, "", "", True),
        ):
            err_buf = io.StringIO()
            with mock.patch.object(lean_ops, "run_managed_subprocess", return_value=fail_res), \
                 contextlib.redirect_stderr(err_buf):
                ret = lean_ops.index_track_upstream_statement(self.cfg, oma_dir, "demo1")
            self.assertFalse(ret)
            self.assertTrue(err_buf.getvalue().strip(), f"expected stderr warning for {fail_res}")


class ServiceDraftBackendPhase3Tests(_TempWorkspaceTestCase):
    def test_test_draft_backend_bounds_timeout_and_catches_load_errors(self) -> None:
        svc = service.FleetService(self.cfg.config_path)

        # Broken load_backend() returns structured ok=False instead of raising uncaught exception
        with mock.patch.object(service, "load_backend", side_effect=RuntimeError("broken backend init")):
            res_err = svc.test_draft_backend({"provider": "local"})
        self.assertFalse(res_err["ok"])
        self.assertFalse(res_err["health"]["ok"])
        self.assertIn("broken backend init", res_err["health"]["message"])

        # Hanging health_check() returns bounded ok=False promptly without stalling the caller
        release_ev = threading.Event()
        self.addCleanup(release_ev.set)

        class _HangingBackend:
            name = "http"

            def health_check(self) -> BackendHealth:
                release_ev.wait(timeout=10.0)
                return BackendHealth(ok=True, backend_name="http", message="late")

        orig_probe = service._probe_backend_health_bounded
        with mock.patch.object(service, "load_backend", return_value=_HangingBackend()), \
             mock.patch.object(
                 service,
                 "_probe_backend_health_bounded",
                 side_effect=lambda cfg_arg, **_kw: orig_probe(cfg_arg, timeout_sec=0.15),
             ):
            t0 = time.monotonic()
            res_to = svc.test_draft_backend(
                {"provider": "http", "url": "http://127.0.0.1:9", "token": "t"}
            )
            elapsed = time.monotonic() - t0
        self.assertFalse(res_to["ok"])
        self.assertFalse(res_to["health"]["ok"])
        self.assertLess(elapsed, 2.5, f"test_draft_backend hung for {elapsed:.2f}s")

    def test_remote_defaults_to_max_ignoring_local_quiet_and_exposes_uses_local_compute(self) -> None:
        from lts_fleet.backends import resolve_remote_compile_limits

        big_host = HostSnapshot("linux", 16, 64.0, 56.0, 8.0, 12.5)
        remote_quiet = _make_cfg(
            self.ws / "remote_quiet",
            {
                "aggressiveness": "quiet",
                "backend": {
                    "provider": "ssh",
                    "fallback_local": False,
                    "nodes": [{"id": "s1", "transport": "ssh", "host": "build.example.invalid"}],
                },
            },
        )
        remote_max = _make_cfg(
            self.ws / "remote_max",
            {
                "aggressiveness": "max",
                "backend": {
                    "provider": "ssh",
                    "fallback_local": False,
                    "nodes": [{"id": "s1", "transport": "ssh", "host": "build.example.invalid"}],
                },
            },
        )

        lim_quiet = resolve_remote_compile_limits(remote_quiet, host_snap=big_host)
        lim_max = resolve_remote_compile_limits(remote_max, host_snap=big_host)
        self.assertEqual(lim_quiet, lim_max)
        quiet_budget = compute_budget("quiet", host=big_host)
        self.assertGreater(lim_quiet["max_concurrent_compiles"], quiet_budget.max_concurrent_compiles)

        ssh_be = SSHCompileBackend(
            remote_quiet,
            node_cfg={"id": "s1", "transport": "ssh", "host": "build.example.invalid"},
        )
        self.assertEqual(ssh_be.aggressiveness, "max")

        remote_svc = service.FleetService(remote_quiet.config_path)
        local_svc = service.FleetService(self.cfg.config_path)
        self.addCleanup(remote_svc.shutdown)
        self.addCleanup(local_svc.shutdown)
        self.assertIs(remote_svc.get_settings()["uses_local_compute"], False)
        self.assertIs(local_svc.get_settings()["uses_local_compute"], True)

        with (
            mock.patch.object(service, "extended_daemon_status", return_value={"daemons": [], "running_count": 0}),
            mock.patch.object(service, "overseer_runtime_status", return_value={"overseers": [], "running_overseers": 0}),
            mock.patch.object(service, "pool_runtime_status", return_value={"pools": [], "running_workers": 0}),
            mock.patch.object(service, "_workspace_is_initialized", return_value=True),
            mock.patch.object(
                service,
                "run_audit",
                return_value={
                    "window_minutes": 20,
                    "backend": "ssh",
                    "workers": [],
                    "fleet_flags": ["NO_AUTO_FLAGS"],
                    "submitter": {"handoff": {}, "batch": {}, "heartbeats": {}},
                    "host": {"aggressiveness": "quiet", "ram_total_gb": 32, "ram_avail_gb": 24, "ram_used_gb": 8, "ram_used_pct": 25, "cpus": 8},
                },
            ),
        ):
            self.assertIs(remote_svc.get_overview(refresh_profile=False)["uses_local_compute"], False)
            self.assertIs(local_svc.get_overview(refresh_profile=False)["uses_local_compute"], True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
