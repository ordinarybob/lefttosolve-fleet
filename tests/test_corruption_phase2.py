"""Phase 2 corruption, concurrency, validation parity, and serializer regression tests.

Strictly offline, temp-directory isolated, and `-W error` clean (no live fleet touches).
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import inspect
import json
import math
import multiprocessing
import os
import shutil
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

from lts_fleet import claims, daemon_ctl, http_util, overseer, submitter
from lts_fleet.backends import inject_transfer_batch_blobs
from lts_fleet.backends.http_worker import HTTPCompileBackend
from lts_fleet.config import (
    CONFIG_SCHEMA_VERSION,
    DEFAULT_CONFIG,
    NON_CLAIM_LOCK_NAMES,
    FleetConfig,
    acquire_reapable_lock,
    atomic_write_text,
    file_lock,
    is_non_claim_lock_name,
    is_v1_config_dict,
    migrate_v1_config_dict,
    release_reapable_lock,
    replace_with_retry,
    validate_config_data,
)
from lts_fleet.gui_server import create_gui_server
from lts_fleet.resources import host_boot_id, process_start_id
from lts_fleet.service import (
    ConflictError,
    FleetService,
    _normalize_backend_health,
    _targets_match_for_secret_restore,
)
from lts_fleet.setup_init import HostSnapshot, _is_provision_lock_live, collect_doctor_report


# ---------- Top-level multiprocessing helpers (Windows spawn-safe) ----------


def _mp_file_lock_worker(
    lock_path_str: str,
    owner_path_str: str,
    start_barrier: object,
    rounds: int,
    out_q: object,
) -> None:
    lp = Path(lock_path_str)
    owner_p = Path(owner_path_str)
    pid = os.getpid()
    try:
        for r in range(rounds):
            start_barrier.wait()  # type: ignore[attr-defined]
            with file_lock(lp, timeout_sec=10.0, poll_sec=0.005) as acquired:
                if not acquired:
                    out_q.put(("error", r, pid, "failed to acquire file_lock"))  # type: ignore[attr-defined]
                    return
                marker = f"{pid}:{r}"
                if owner_p.exists():
                    existing = owner_p.read_text(encoding="utf-8")
                    if existing:
                        out_q.put(("overlap", r, pid, existing))  # type: ignore[attr-defined]
                        return
                owner_p.write_text(marker, encoding="utf-8")
                time.sleep(0.01)
                after = owner_p.read_text(encoding="utf-8")
                if after != marker:
                    out_q.put(("overlap", r, pid, after))  # type: ignore[attr-defined]
                    return
                owner_p.write_text("", encoding="utf-8")
                out_q.put(("ok", r, pid, marker))  # type: ignore[attr-defined]
    except BaseException as exc:
        out_q.put(("exc", -1, pid, repr(exc)))  # type: ignore[attr-defined]


def _mp_reap_race_worker(
    worker_idx: int,
    lock_path_str: str,
    start_barrier: object,
    mid_barrier: object,
    end_barrier: object,
    rounds: int,
    out_q: object,
) -> None:
    lp = Path(lock_path_str)
    pid = os.getpid()

    def _is_dead_seed(path: Path) -> bool:
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except Exception:
            return False
        return isinstance(data, dict) and data.get("dead") is True

    try:
        for r in range(rounds):
            if worker_idx == 0:
                dead_payload = json.dumps(
                    {"pid": 999999, "dead": True, "round": r, "token": f"dead-{r}"}
                ) + "\n"
                lp.write_text(dead_payload, encoding="utf-8")
            start_barrier.wait()  # type: ignore[attr-defined]
            tok = f"live-{r}-{worker_idx}-{pid}"
            payload = json.dumps(
                {"pid": pid, "dead": False, "round": r, "token": tok}
            ) + "\n"
            fd = acquire_reapable_lock(
                lp,
                payload=payload,
                is_stale_fn=_is_dead_seed,
                timeout_sec=0.0,
            )
            acquired = fd is not None
            ino: int | None = None
            if fd is not None:
                try:
                    ino = os.fstat(fd).st_ino
                finally:
                    os.close(fd)
                out_q.put(("win", r, worker_idx, pid))  # type: ignore[attr-defined]
            mid_barrier.wait()  # type: ignore[attr-defined]
            if acquired:
                released = release_reapable_lock(
                    lp,
                    expected_token=tok,
                    expected_ino=ino,
                    owner_pid=pid,
                )
                if not released:
                    out_q.put(("release_fail", r, worker_idx, pid))  # type: ignore[attr-defined]
            end_barrier.wait()  # type: ignore[attr-defined]
    except BaseException as exc:
        out_q.put(("exc", -1, worker_idx, repr(exc)))  # type: ignore[attr-defined]


def _mp_disjoint_save_settings_worker(
    cfg_path_str: str,
    patch: dict[str, object],
    barrier: object,
    out_q: object,
) -> None:
    svc = FleetService(Path(cfg_path_str))
    try:
        barrier.wait()  # type: ignore[attr-defined]
        for attempt in range(8):
            try:
                svc.save_settings(patch, auto_regen_prompts=False)
                out_q.put(("ok", os.getpid(), attempt))  # type: ignore[attr-defined]
                return
            except ConflictError:
                time.sleep(0.02 * (attempt + 1))
        out_q.put(("error", os.getpid(), "exhausted ConflictError retries"))  # type: ignore[attr-defined]
    except BaseException as exc:
        out_q.put(("exc", os.getpid(), repr(exc)))  # type: ignore[attr-defined]
    finally:
        svc.shutdown()


def _mp_raw_config_save_worker(
    cfg_path_str: str,
    worker_tag: str,
    depth_val: int,
    barrier: object,
    rounds: int,
    out_q: object,
) -> None:
    cfg_path = Path(cfg_path_str)
    try:
        barrier.wait()  # type: ignore[attr-defined]
        for r in range(rounds):
            cfg = FleetConfig.load(explicit_path=str(cfg_path))
            cfg.data["github_handle"] = f"{worker_tag}-{r}"
            cfg.data["discovery"]["max_depth"] = depth_val
            cfg.save()
        out_q.put(("ok", worker_tag))  # type: ignore[attr-defined]
    except BaseException as exc:
        out_q.put(("exc", worker_tag, repr(exc)))  # type: ignore[attr-defined]


# ---------- Helper utilities ----------


def _extract_js_function(source: str, func_name: str) -> str:
    """Extract a named JS `function <name>(...) { ... }` block by balanced braces."""
    needle = f"function {func_name}("
    start = source.find(needle)
    if start < 0:
        raise AssertionError(f"Could not locate JS function {func_name!r} in app.js")
    paren_open = source.find("(", start)
    paren_depth = 0
    brace_open = -1
    for k in range(paren_open, len(source)):
        if source[k] == "(":
            paren_depth += 1
        elif source[k] == ")":
            paren_depth -= 1
            if paren_depth == 0:
                brace_open = source.find("{", k + 1)
                break
    if brace_open < 0:
        raise AssertionError(f"Could not locate opening brace for JS function {func_name!r}")

    i = brace_open
    n = len(source)
    depth = 0
    in_single = False
    in_double = False
    in_line_comment = False
    in_block_comment = False
    template_expr_stack: list[int] = []
    in_template = False

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue
        if in_single:
            if ch == "\\":
                i += 2
                continue
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if in_template:
            if ch == "\\":
                i += 2
                continue
            if ch == "`":
                in_template = False
                i += 1
                continue
            if ch == "$" and nxt == "{":
                template_expr_stack.append(depth)
                depth += 1
                in_template = False
                i += 2
                continue
            i += 1
            continue

        if ch == "/" and nxt == "/":
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch == "/":
            # Handle regex literals like /'/g after delimiters/operators/keywords so quotes inside don't desync.
            prev_idx = i - 1
            while prev_idx >= 0 and source[prev_idx].isspace():
                prev_idx -= 1
            prev_ch = source[prev_idx] if prev_idx >= 0 else ""
            if prev_ch in ("", "(", "[", "{", ",", ";", "=", "!", "&", "|", "?", ":", "+", "-", "*", "%", "~", "^", "<", ">"):
                j = i + 1
                in_cls = False
                while j < n:
                    rj = source[j]
                    if rj == "\\":
                        j += 2
                        continue
                    if rj == "[":
                        in_cls = True
                    elif rj == "]":
                        in_cls = False
                    elif rj == "/" and not in_cls:
                        j += 1
                        while j < n and source[j].isalpha():
                            j += 1
                        i = j
                        break
                    elif rj == "\n":
                        i += 1
                        break
                    j += 1
                else:
                    i += 1
                continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        if ch == "`":
            in_template = True
            i += 1
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if template_expr_stack and depth == template_expr_stack[-1]:
                template_expr_stack.pop()
                in_template = True
            elif depth == 0:
                return source[start : i + 1]
        i += 1

    raise AssertionError(f"Unbalanced braces while extracting JS function {func_name!r}")


def _make_base_config(ws: Path) -> dict[str, object]:
    return {
        "schema_version": CONFIG_SCHEMA_VERSION,
        "workspace_dir": str(ws),
        "github_handle": "alice",
        "aggressiveness": "balanced",
        "pools": [
            {
                "name": "default",
                "harness": "antigravity",
                "model": "default",
                "effort": "default",
                "workers": 2,
                "tier": "any",
            }
        ],
    }


def _live_lock_meta(pid: int | None = None, **extra: object) -> dict[str, object]:
    p = os.getpid() if pid is None else pid
    meta: dict[str, object] = {
        "pid": p,
        "boot_id": host_boot_id(),
        "proc_start": process_start_id(p),
        "ts": time.time(),
    }
    meta.update(extra)
    return meta


class _LocalHttpClient:
    def __init__(self, host: str, port: int) -> None:
        self.host = host
        self.port = port

    def request(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=10)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            data = resp.read()
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, hdrs, data
        finally:
            conn.close()


# ---------- Tests ----------


class TestPhase2ConfigAndLocking(unittest.TestCase):
    def setUp(self) -> None:
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("LTS_FLEET_ALLOW_PLUGINS", "LTS_FLEET_TRUSTED_PLUGIN_ROOTS")
        }
        ep = mock.patch.dict(os.environ, clean_env, clear=True)
        ep.start()
        self.addCleanup(ep.stop)

        self._tmp = tempfile.TemporaryDirectory(prefix="lts_p2_cfg_")
        self.ws = Path(self._tmp.name)
        self.cfg_path = self.ws / "fleet.config.json"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_non_claim_lock_names_helper(self) -> None:
        self.assertTrue(
            {"send.lock", ".prune.lock", ".provision.lock", "oma_lake_build.lock"}.issubset(
                NON_CLAIM_LOCK_NAMES
            )
        )
        for name in (
            "send.lock",
            ".prune.lock",
            ".provision.lock",
            "oma_lake_build.lock",
            "oma_lake_build_abc123.lock",
            ".hidden.lock",
            "send.lock.guard",
        ):
            self.assertTrue(is_non_claim_lock_name(name), name)
        for claim_name in ("P1.lock", "P1.R1.H1.lock", "erdos_42.lock"):
            self.assertFalse(is_non_claim_lock_name(claim_name), claim_name)

    def test_replace_with_retry_recovers_transient_permission_error(self) -> None:
        src = self.ws / "src.tmp"
        dst = self.ws / "dst.json"
        src.write_text("new-content\n", encoding="utf-8")
        dst.write_text("old-content\n", encoding="utf-8")

        orig_replace = Path.replace
        calls = {"n": 0}

        def flaky_replace(self_p: Path, target: Path) -> Path:
            if self_p == src:
                calls["n"] += 1
                if calls["n"] <= 2:
                    raise PermissionError(13, "transient sharing violation")
            return orig_replace(self_p, target)

        with mock.patch.object(Path, "replace", flaky_replace):
            replace_with_retry(src, dst, attempts=5, base_sleep_sec=0.001)
        self.assertEqual(calls["n"], 3)
        self.assertEqual(dst.read_text(encoding="utf-8"), "new-content\n")

        src2 = self.ws / "src2.tmp"
        src2.write_text("fail\n", encoding="utf-8")
        with mock.patch.object(Path, "replace", side_effect=PermissionError(13, "locked")):
            with self.assertRaises(PermissionError):
                replace_with_retry(src2, dst, attempts=3, base_sleep_sec=0.001)

    def test_file_lock_mutual_exclusion_threads_and_processes(self) -> None:
        lp = self.ws / "shared.lock"
        active = 0
        max_active = 0
        guard = threading.Lock()
        barrier = threading.Barrier(4)
        errors: list[BaseException] = []

        def _thread_work() -> None:
            nonlocal active, max_active
            try:
                barrier.wait()
                for _ in range(10):
                    with file_lock(lp, timeout_sec=10.0, poll_sec=0.002) as got:
                        if not got:
                            raise AssertionError("thread failed to acquire file_lock")
                        with guard:
                            active += 1
                            if active > max_active:
                                max_active = active
                        time.sleep(0.003)
                        with guard:
                            active -= 1
            except BaseException as exc:
                with guard:
                    errors.append(exc)

        threads = [threading.Thread(target=_thread_work) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15)
        self.assertEqual(errors, [])
        self.assertEqual(max_active, 1)

        # Cross-process mutual exclusion across 2 spawned processes
        ctx = multiprocessing.get_context("spawn")
        owner_p = self.ws / "owner_marker.txt"
        mp_lp = self.ws / "mp_shared.lock"
        mp_barrier = ctx.Barrier(2)
        out_q = ctx.Queue()
        procs = [
            ctx.Process(target=_mp_file_lock_worker, args=(str(mp_lp), str(owner_p), mp_barrier, 8, out_q))
            for _ in range(2)
        ]
        try:
            for p in procs:
                p.start()
            for p in procs:
                p.join(timeout=20)
                self.assertEqual(p.exitcode, 0)
            results = []
            while not out_q.empty():
                results.append(out_q.get_nowait())
            bad = [r for r in results if r[0] != "ok"]
            self.assertEqual(bad, [], results)
            self.assertEqual(len(results), 16)
        finally:
            for p in procs:
                if p.is_alive():
                    p.terminate()
                p.join(timeout=5)
                p.close()
            out_q.close()
            out_q.join_thread()

    def test_acquire_reapable_lock_four_process_twenty_round_stress(self) -> None:
        ctx = multiprocessing.get_context("spawn")
        lp = self.ws / "reap_stress.lock"
        rounds = 20
        n_procs = 4
        start_b = ctx.Barrier(n_procs)
        mid_b = ctx.Barrier(n_procs)
        end_b = ctx.Barrier(n_procs)
        out_q = ctx.Queue()
        procs = [
            ctx.Process(
                target=_mp_reap_race_worker,
                args=(idx, str(lp), start_b, mid_b, end_b, rounds, out_q),
            )
            for idx in range(n_procs)
        ]
        try:
            for p in procs:
                p.start()
            for p in procs:
                p.join(timeout=30)
                self.assertEqual(p.exitcode, 0)
            events = []
            while not out_q.empty():
                events.append(out_q.get_nowait())
        finally:
            for p in procs:
                if p.is_alive():
                    p.terminate()
                p.join(timeout=5)
                p.close()
            out_q.close()
            out_q.join_thread()

        bad = [ev for ev in events if ev[0] != "win"]
        self.assertEqual(bad, [], events)
        winners_by_round: dict[int, list[int]] = {r: [] for r in range(rounds)}
        for _tag, r, _idx, pid in events:
            winners_by_round[r].append(pid)
        double_acquires = {r: pids for r, pids in winners_by_round.items() if len(pids) != 1}
        self.assertEqual(double_acquires, {}, winners_by_round)
        self.assertFalse(lp.exists())

    def test_release_reapable_lock_refuses_mismatched_identity(self) -> None:
        lp = self.ws / "owned.lock"
        tok = "tok-right-123"
        payload = json.dumps({"pid": os.getpid(), "token": tok}) + "\n"
        fd = acquire_reapable_lock(lp, payload=payload, is_stale_fn=lambda _p: False)
        self.assertIsNotNone(fd)
        assert fd is not None
        try:
            ino = os.fstat(fd).st_ino
        finally:
            os.close(fd)

        self.assertFalse(
            release_reapable_lock(lp, expected_token="tok-wrong", expected_ino=ino, owner_pid=os.getpid())
        )
        self.assertTrue(lp.is_file())
        self.assertFalse(
            release_reapable_lock(lp, expected_token=tok, expected_ino=ino + 1, owner_pid=os.getpid())
        )
        self.assertTrue(lp.is_file())
        self.assertFalse(
            release_reapable_lock(lp, expected_token=tok, expected_ino=ino, owner_pid=os.getpid() + 1)
        )
        self.assertTrue(lp.is_file())
        self.assertTrue(
            release_reapable_lock(lp, expected_token=tok, expected_ino=ino, owner_pid=os.getpid())
        )
        self.assertFalse(lp.exists())

    def test_utf8_bom_load_and_reload_inode_and_workspace_refresh(self) -> None:
        ws_a = self.ws / "ws_a"
        ws_b = self.ws / "ws_b"
        ws_a.mkdir()
        ws_b.mkdir()
        data_a = _make_base_config(ws_a)
        data_a["resources"] = {"lean_memory_mb": 4096}
        raw_a = json.dumps(data_a, indent=2) + "\n"
        self.cfg_path.write_bytes(b"\xef\xbb\xbf" + raw_a.encode("utf-8"))

        # Untrusted fleet.config.json must refuse redirecting workspace_dir to another directory
        with self.assertRaises(ValueError):
            FleetConfig.load(explicit_path=str(self.cfg_path))
        with mock.patch.dict(os.environ, {"LTS_FLEET_ALLOW_PLUGINS": "1"}):
            with self.assertRaises(ValueError):
                FleetConfig.load(explicit_path=str(self.cfg_path))

        trusted_root = str(self.cfg_path.parent.resolve())
        with mock.patch.dict(os.environ, {"LTS_FLEET_TRUSTED_PLUGIN_ROOTS": trusted_root}):
            cfg = FleetConfig.load(explicit_path=str(self.cfg_path))
            self.assertEqual(cfg.data["resources"]["lean_memory_mb"], 4096)
            self.assertEqual(cfg.paths.root, ws_a.resolve())
            st_before = self.cfg_path.stat()

            # Same-size, same-mtime_ns, different-inode atomic replacement
            data_same_len = dict(data_a)
            data_same_len["resources"] = {"lean_memory_mb": 8192}
            raw_same_len = json.dumps(data_same_len, indent=2) + "\n"
            self.assertEqual(len(raw_same_len.encode("utf-8")), len(raw_a.encode("utf-8")))
            tmp = self.ws / "replace_same.tmp"
            tmp.write_bytes(b"\xef\xbb\xbf" + raw_same_len.encode("utf-8"))
            os.utime(tmp, ns=(st_before.st_atime_ns, st_before.st_mtime_ns))
            tmp_ino = tmp.stat().st_ino
            tmp.replace(self.cfg_path)
            st_after = self.cfg_path.stat()
            self.assertEqual(st_after.st_size, st_before.st_size)
            self.assertEqual(st_after.st_mtime_ns, st_before.st_mtime_ns)
            if tmp_ino != st_before.st_ino:
                # Verify cfg._stat_key tracked the original inode before reload
                cfg._stat_key = (st_before.st_mtime_ns, st_before.st_size, st_before.st_ino)
                self.assertTrue(cfg.reload_if_changed())
                self.assertEqual(cfg.data["resources"]["lean_memory_mb"], 8192)
            else:
                self.skipTest("filesystem reused inode immediately across atomic replace")

            # Refresh self.paths when workspace_dir changes
            data_b = _make_base_config(ws_b)
            atomic_write_text(self.cfg_path, json.dumps(data_b, indent=2) + "\n")
            self.assertTrue(cfg.reload_if_changed())
            self.assertEqual(cfg.paths.root, ws_b.resolve())

    def test_schema_validation_defaults_and_v1_migration(self) -> None:
        # Empty dict remains allowed; non-empty dict without schema_version is rejected
        empty_cfg = FleetConfig({}, self.cfg_path)
        self.assertEqual(empty_cfg.data["schema_version"], CONFIG_SCHEMA_VERSION)
        with self.assertRaises(ValueError):
            FleetConfig({"github_handle": "alice"}, self.cfg_path)
        self.cfg_path.write_text(json.dumps({"github_handle": "alice"}), encoding="utf-8")
        with self.assertRaises(ValueError):
            FleetConfig.load(explicit_path=str(self.cfg_path), allow_corrupt=False)

        # Invalid section types, bad scalars, and huge integer overflow rejected cleanly
        bad_payloads: list[dict[str, object]] = [
            {"schema_version": 2, "resources": None},
            {"schema_version": 2, "backend": "local"},
            {"schema_version": 2, "resources": {"compile_timeout_sec": 0}},
            {"schema_version": 2, "resources": {"compile_timeout_sec": "auto"}},
            {
                "schema_version": 2,
                "pools": [{"name": "default", "workers": 10**400}],
            },
        ]
        for bad in bad_payloads:
            with self.assertRaises((ValueError, TypeError), msg=repr(bad)):
                FleetConfig(bad, self.cfg_path)

        # Defaults
        self.assertEqual(DEFAULT_CONFIG["resources"]["max_commit_pct"], 87.0)
        self.assertIs(DEFAULT_CONFIG["discovery"]["allow_reported_solved_elsewhere"], False)

        # v1 detection and deterministic migration preserving custom sections
        v1_doc: dict[str, object] = {
            "worker_count": 3,
            "submitter_count": 2,
            "github_handle": "migrator",
            "aggressiveness": "quiet",
            "resources": {"max_commit_pct": 85.0, "compile_timeout_sec": 420},
            "submission": {"mode": "pr", "flush_min_files": 3},
            "discovery": {"max_depth": 1, "allow_reported_solved_elsewhere": True},
            "hygiene": {"scratch_prune_hours": 1.5},
            "overseer": {"idle_warn_minutes": 19},
            "backend": {"provider": "local", "fallback_local": False, "nodes": []},
            "tools": {"git_bin": "git"},
        }
        self.assertTrue(is_v1_config_dict(v1_doc))
        self.assertTrue(is_v1_config_dict({"schema_version": 1, "github_handle": "old"}))
        self.assertFalse(is_v1_config_dict(_make_base_config(self.ws)))
        migrated = migrate_v1_config_dict(v1_doc)
        self.assertEqual(migrated["schema_version"], CONFIG_SCHEMA_VERSION)
        self.assertEqual(migrated["pools"][0]["workers"], 3)
        self.assertEqual(migrated["submission"]["submitters"], 2)
        self.assertEqual(migrated["submission"]["mode"], "pr")
        self.assertEqual(migrated["resources"]["max_commit_pct"], 85.0)
        self.assertEqual(migrated["resources"]["compile_timeout_sec"], 420)
        self.assertIs(migrated["discovery"]["allow_reported_solved_elsewhere"], True)
        self.assertEqual(migrated["hygiene"]["scratch_prune_hours"], 1.5)
        self.assertEqual(migrated["overseer"]["idle_warn_minutes"], 19)
        self.assertIs(migrated["backend"]["fallback_local"], False)
        self.assertEqual(migrated["backend"]["nodes"], [])
        self.assertEqual(migrated["tools"]["git_bin"], "git")


class TestPhase2HttpUtil(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="lts_p2_http_")
        self.ws = Path(self._tmp.name)
        self.cfg = FleetConfig(_make_base_config(self.ws), self.ws / "fleet.config.json")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_truncated_curl_200_rejected_and_download_skips_write(self) -> None:
        raw = b"HTTP/1.1 200 OK\r\n\r\ndef H1 : Prop := True\n200\n"
        fake_res = subprocess.CompletedProcess(["curl"], returncode=18, stdout=raw, stderr=b"partial")
        dst = self.ws / "reductions" / "P1.lean"
        with mock.patch("lts_fleet.http_util._curl_bin", return_value="curl"), \
             mock.patch("lts_fleet.http_util.subprocess.run", return_value=fake_res):
            code, body = http_util.http_get_text("https://example.invalid/P1.lean", cfg=self.cfg)
            self.assertEqual((code, body), (0, ""))
            ok = http_util.download_file("https://example.invalid/P1.lean", dst, cfg=self.cfg)
            self.assertFalse(ok)
            self.assertFalse(dst.exists())

    def test_curl_exit_18_with_429_records_backoff(self) -> None:
        raw = b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 45\r\n\r\nrate limited\n429\n"
        fake_res = subprocess.CompletedProcess(["curl"], returncode=18, stdout=raw, stderr=b"partial")
        with mock.patch("lts_fleet.http_util._curl_bin", return_value="curl"), \
             mock.patch("lts_fleet.http_util.subprocess.run", return_value=fake_res):
            code, body = http_util.http_get_text("https://example.invalid/api", cfg=self.cfg)
        self.assertEqual((code, body), (429, ""))
        self.assertTrue(self.cfg.paths.api_backoff_file.is_file())
        backoff = json.loads(self.cfg.paths.api_backoff_file.read_text(encoding="utf-8"))
        self.assertGreater(float(backoff["until_epoch"]), time.time() + 10.0)

    def test_curl_probe_status_returns_zero_on_nonzero_exit(self) -> None:
        fake_res = subprocess.CompletedProcess(["curl"], returncode=28, stdout=b"\n200\n", stderr=b"timeout")
        with mock.patch("lts_fleet.http_util.subprocess.run", return_value=fake_res):
            self.assertEqual(
                http_util._curl_probe_status("curl", "https://example.invalid/f", head=True, timeout=2),
                0,
            )

    def test_http_get_text_curl_timeout_with_302_returns_zero(self) -> None:
        raw = b"HTTP/1.1 302 Found\r\nLocation: https://example.invalid/next\r\n\r\n\n302\n"
        fake_res = subprocess.CompletedProcess(["curl"], returncode=28, stdout=raw, stderr=b"timeout")
        with mock.patch("lts_fleet.http_util._curl_bin", return_value="curl"), \
             mock.patch("lts_fleet.http_util.subprocess.run", return_value=fake_res):
            code, body = http_util.http_get_text("https://example.invalid/redirect", cfg=self.cfg)
        self.assertEqual((code, body), (0, ""))


class TestPhase2ClaimsSubmitterAndParity(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="lts_p2_core_")
        self.ws = Path(self._tmp.name)
        self.cfg_path = self.ws / "fleet.config.json"
        self.cfg = FleetConfig(_make_base_config(self.ws), self.cfg_path)
        self.cfg.paths.ensure_runtime_dirs()
        self.cfg.save()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_claims_ignore_internal_locks_and_respect_prune_lock_and_pause(self) -> None:
        claims_dir = self.cfg.paths.claims_dir
        prov_lock = claims_dir / ".provision.lock"
        lake_lock = claims_dir / "oma_lake_build.lock"
        real_lock = claims_dir / "P1.lock"

        prov_lock.write_text(json.dumps(_live_lock_meta()), encoding="utf-8")
        lake_lock.write_text(json.dumps(_live_lock_meta()), encoding="utf-8")
        real_lock.write_text(
            json.dumps(_live_lock_meta(solver="a", claimed_utc="2026-01-01T00:00:00Z")),
            encoding="utf-8",
        )

        # list_active_locks skips internal non-claim locks
        active = claims.list_active_locks(self.cfg)
        self.assertEqual([item["problem"] for item in active], ["P1"])

        # Backdate all locks well past stale threshold
        old_ts = time.time() - 7200.0
        for p in (prov_lock, lake_lock, real_lock):
            os.utime(p, (old_ts, old_ts))

        # When .prune.lock is held, prune_stale returns (0, 0) without unlinking
        prune_lock = claims_dir / ".prune.lock"
        atomic_write_text(prune_lock, json.dumps(_live_lock_meta()) + "\n")
        with file_lock(prune_lock, timeout_sec=2.0) as held:
            self.assertTrue(held)
            res = claims.prune_stale(self.cfg, stale_minutes=60)
        self.assertEqual(res, (0, 0))
        self.assertTrue(real_lock.is_file())
        self.assertTrue(prov_lock.is_file())
        self.assertTrue(lake_lock.is_file())
        prune_lock.unlink(missing_ok=True)

        # Paused workspace claim locks survive prune_stale
        self.cfg.paths.paused_flag.write_text("maintenance\n", encoding="utf-8")
        os.utime(self.cfg.paths.paused_flag, (old_ts + 60.0, old_ts + 60.0))
        claims.prune_stale(self.cfg, stale_minutes=60)
        self.assertTrue(real_lock.is_file())
        self.assertTrue(prov_lock.is_file())
        self.assertTrue(lake_lock.is_file())

        # resume_fleet skips .provision.lock and oma_lake_build.lock while refreshing P1.lock
        prov_mt_before = prov_lock.stat().st_mtime_ns
        lake_mt_before = lake_lock.stat().st_mtime_ns
        real_mt_before = real_lock.stat().st_mtime_ns
        overseer.resume_fleet(self.cfg)
        self.assertEqual(prov_lock.stat().st_mtime_ns, prov_mt_before)
        self.assertEqual(lake_lock.stat().st_mtime_ns, lake_mt_before)
        self.assertGreater(real_lock.stat().st_mtime_ns, real_mt_before)

    def test_submitter_zero_byte_daemon_lock_and_live_send_lock_protection(self) -> None:
        daemon_lock = self.cfg.paths.handoff_dir / "daemon_submitter.lock"
        daemon_lock.write_bytes(b"")
        self.assertFalse(submitter._daemon_owner_is_dead(self.cfg, "submitter"))

        tok = submitter._acquire_send_lock(self.cfg, "submitter", stale_sec=720)
        self.assertIsNotNone(tok)
        try:
            old_ts = time.time() - 900.0
            os.utime(self.cfg.paths.send_lock, (old_ts, old_ts))
            stolen = submitter._acquire_send_lock(self.cfg, "refresher", stale_sec=0)
            self.assertIsNone(stolen)
            held_meta = json.loads(self.cfg.paths.send_lock.read_text(encoding="utf-8"))
            self.assertEqual(held_meta.get("token"), tok)
        finally:
            submitter._release_send_lock(self.cfg, tok)

    def test_config_validation_parity_and_float_survival_on_speed_change(self) -> None:
        doc = _make_base_config(self.ws)
        doc["hygiene"] = {"scratch_prune_hours": 0.5}
        atomic_write_text(self.cfg_path, json.dumps(doc, indent=2) + "\n")
        cfg = FleetConfig.load(explicit_path=str(self.cfg_path))

        errs_shared, _warns_shared = validate_config_data(cfg.data)
        self.assertEqual(errs_shared, [])
        ov_rep = overseer.validate_config(cfg)
        self.assertTrue(ov_rep.get("ok"), ov_rep)

        svc = FleetService(self.cfg_path)
        try:
            res = svc.set_aggressiveness("quiet")
        finally:
            svc.shutdown()
        self.assertTrue(res["ok"], res)
        reloaded = FleetConfig.load(explicit_path=str(self.cfg_path))
        self.assertEqual(reloaded.aggressiveness, "quiet")
        self.assertEqual(reloaded.data["hygiene"]["scratch_prune_hours"], 0.5)

    def test_save_ui_prefs_refuses_to_wipe_corrupt_file(self) -> None:
        prefs_path = self.ws / "ui_prefs.json"
        corrupt_text = "{corrupt-ui-prefs"
        prefs_path.write_text(corrupt_text, encoding="utf-8")
        svc = FleetService(self.cfg_path)
        try:
            with mock.patch("lts_fleet.service.user_ui_prefs_path", return_value=prefs_path):
                raised_or_rejected = False
                try:
                    res = svc.save_ui_prefs({"theme": "light"})
                    if isinstance(res, dict) and res.get("ok") is False:
                        raised_or_rejected = True
                except (ValueError, OSError, RuntimeError):
                    raised_or_rejected = True
        finally:
            svc.shutdown()
        self.assertTrue(raised_or_rejected, "save_ui_prefs must refuse to wipe corrupt ui_prefs.json")
        self.assertEqual(prefs_path.read_text(encoding="utf-8"), corrupt_text)

    def test_two_process_concurrent_save_preserves_disjoint_updates_and_valid_bak(self) -> None:
        ctx = multiprocessing.get_context("spawn")
        barrier_a = ctx.Barrier(2)
        q_a = ctx.Queue()
        procs_a = [
            ctx.Process(
                target=_mp_disjoint_save_settings_worker,
                args=(str(self.cfg_path), {"discovery": {"max_depth": 3}}, barrier_a, q_a),
            ),
            ctx.Process(
                target=_mp_disjoint_save_settings_worker,
                args=(str(self.cfg_path), {"hygiene": {"scratch_prune_hours": 0.5}}, barrier_a, q_a),
            ),
        ]
        try:
            for p in procs_a:
                p.start()
            for p in procs_a:
                p.join(timeout=20)
                self.assertEqual(p.exitcode, 0)
            res_a = [q_a.get_nowait() for _ in range(2)]
        finally:
            for p in procs_a:
                if p.is_alive():
                    p.terminate()
                p.join(timeout=5)
                p.close()
            q_a.close()
            q_a.join_thread()

        self.assertTrue(all(item[0] == "ok" for item in res_a), res_a)
        after_a = FleetConfig.load(explicit_path=str(self.cfg_path))
        self.assertEqual(after_a.data["discovery"]["max_depth"], 3)
        self.assertEqual(after_a.data["hygiene"]["scratch_prune_hours"], 0.5)
        bak_path = self.cfg_path.with_suffix(".json.bak")
        self.assertTrue(bak_path.is_file())
        bak_doc = json.loads(bak_path.read_text(encoding="utf-8-sig"))
        self.assertEqual(bak_doc["schema_version"], CONFIG_SCHEMA_VERSION)

        # Also verify raw concurrent FleetConfig.save() never corrupts primary or .json.bak
        barrier_b = ctx.Barrier(2)
        q_b = ctx.Queue()
        procs_b = [
            ctx.Process(
                target=_mp_raw_config_save_worker,
                args=(str(self.cfg_path), "proc-one", 1, barrier_b, 8, q_b),
            ),
            ctx.Process(
                target=_mp_raw_config_save_worker,
                args=(str(self.cfg_path), "proc-two", 2, barrier_b, 8, q_b),
            ),
        ]
        try:
            for p in procs_b:
                p.start()
            for p in procs_b:
                p.join(timeout=20)
                self.assertEqual(p.exitcode, 0)
            res_b = [q_b.get_nowait() for _ in range(2)]
        finally:
            for p in procs_b:
                if p.is_alive():
                    p.terminate()
                p.join(timeout=5)
                p.close()
            q_b.close()
            q_b.join_thread()

        self.assertTrue(all(item[0] == "ok" for item in res_b), res_b)
        prim_doc = json.loads(self.cfg_path.read_text(encoding="utf-8-sig"))
        bak_doc_after = json.loads(bak_path.read_text(encoding="utf-8-sig"))
        self.assertEqual(prim_doc["schema_version"], CONFIG_SCHEMA_VERSION)
        self.assertEqual(bak_doc_after["schema_version"], CONFIG_SCHEMA_VERSION)
        self.assertIn(prim_doc["discovery"]["max_depth"], (1, 2))
        self.assertIn(bak_doc_after["discovery"]["max_depth"], (1, 2, 3))

    def test_doctor_defaults_readonly_and_provision_rejects_nonstring_effort(self) -> None:
        sig = inspect.signature(collect_doctor_report)
        self.assertIs(sig.parameters["auto_heal"].default, False)

        fake_snap = HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0)
        with mock.patch("lts_fleet.setup_init.probe_host", return_value=fake_snap), \
             mock.patch("lts_fleet.setup_init.auto_heal_workspace") as mock_heal:
            rep = collect_doctor_report(self.cfg, host=fake_snap)
        mock_heal.assert_not_called()
        self.assertIn("checks", rep)

        srv = create_gui_server(self.cfg_path, host="127.0.0.1", port=0, auth_token="test-tok-p2")
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        try:
            client = _LocalHttpClient(srv.bound_host, srv.bound_port)
            st, _hdrs, raw = client.request(
                "POST",
                "/api/wizard/provision",
                headers={
                    "X-LTS-Token": srv.auth_token,
                    "Content-Type": "application/json",
                    "Origin": srv.base_url,
                },
                body=json.dumps({"effort": 123, "skip_clone": True}).encode("utf-8"),
            )
            self.assertEqual(st, 400, raw)
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=3)
            srv.service.shutdown()
            srv.cleanup_redirect_dirs(final=True)

    def test_doctor_readonly_skips_python3_shim_when_claims_exists(self) -> None:
        self.cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
        shim_py3 = self.cfg.paths.bin_dir / "python3"
        self.assertFalse(shim_py3.exists())
        fake_snap = HostSnapshot("linux", 8, 32.0, 24.0, 8.0, 25.0)
        ok_proc = subprocess.CompletedProcess(["bash"], returncode=0, stdout=b"", stderr=b"")
        with mock.patch("lts_fleet.setup_init.probe_host", return_value=fake_snap), \
             mock.patch.object(self.cfg, "resolve_bash", return_value="bash"), \
             mock.patch("lts_fleet.setup_init._doctor_probe_run", return_value=(ok_proc, "")):
            collect_doctor_report(self.cfg, host=fake_snap, auto_heal=False)
        self.assertFalse(shim_py3.exists())

    def test_http_compile_backend_empty_node_token_does_not_inherit(self) -> None:
        with mock.patch.dict(os.environ, {"LTS_WORKER_TOKEN": "env-secret-tok"}, clear=False):
            backend = HTTPCompileBackend(
                self.cfg,
                options={
                    "token": "opt-secret-tok",
                    "url": "http://127.0.0.1:18080",
                    "allow_insecure_http": True,
                },
                node_cfg={
                    "id": "n1",
                    "url": "http://127.0.0.1:18080",
                    "allow_insecure_http": True,
                    "token": "",
                },
            )
        self.assertEqual(backend.token, "")

    def test_secret_restore_and_backend_health_reject_bool_and_nonfinite(self) -> None:
        ssh_old = {"transport": "ssh", "host": "host-a", "port": 22, "user": "alice"}
        self.assertFalse(_targets_match_for_secret_restore({**ssh_old, "port": True}, ssh_old))
        self.assertFalse(_targets_match_for_secret_restore({**ssh_old, "port": False}, ssh_old))
        self.assertFalse(_targets_match_for_secret_restore({**ssh_old, "port": float("inf")}, ssh_old))
        self.assertFalse(
            _targets_match_for_secret_restore({**ssh_old, "port": True}, {**ssh_old, "port": 1})
        )

        class _BadHealthObj:
            def to_dict(self) -> dict[str, object]:
                return {
                    "ok": True,
                    "backend_name": "custom",
                    "latency_ms": float("inf"),
                    "total_slots": True,
                    "free_slots": float("inf"),
                }

        for raw in (
            {
                "ok": True,
                "backend_name": "b",
                "latency_ms": float("inf"),
                "total_slots": True,
                "free_slots": float("inf"),
            },
            {
                "ok": True,
                "backend_name": "b",
                "latency_ms": True,
                "total_slots": float("inf"),
                "free_slots": False,
            },
            _BadHealthObj(),
        ):
            norm = _normalize_backend_health(raw, backend_name="b", elapsed_ms=12.5)
            self.assertNotIsInstance(norm["latency_ms"], bool)
            self.assertTrue(math.isfinite(float(norm["latency_ms"])), norm)
            self.assertNotIsInstance(norm["total_slots"], bool)
            self.assertEqual(norm["total_slots"], 0, norm)
            self.assertNotIsInstance(norm["free_slots"], bool)
            self.assertEqual(norm["free_slots"], 0, norm)

    def test_inject_transfer_batch_blobs_refuses_while_batch_lock_live(self) -> None:
        oma_dir = self.ws / "oma"
        batch_dir = oma_dir / ".oma" / "batch"
        lock_dir = batch_dir / "lock"
        lock_dir.mkdir(parents=True, exist_ok=True)
        (lock_dir / "pid").write_text(f"{os.getpid()}\n", encoding="utf-8")
        queue_tsv = batch_dir / "queue.tsv"
        orig_queue = f"100\tproofs/P0.lean\t{'0' * 40}\tP0\tlease0\n"
        queue_tsv.write_text(orig_queue, encoding="utf-8")

        blob_bytes = b"theorem T : True := trivial\n"
        blob_sha = hashlib.sha1(b"blob " + str(len(blob_bytes)).encode("ascii") + b"\x00" + blob_bytes).hexdigest()
        transfer_batch = {
            "blobs": {blob_sha: base64.b64encode(blob_bytes).decode("ascii")},
            "queue_rows": [f"123\tproofs/P1.lean\t{blob_sha}\tP1\tlease1"],
        }
        fake_git = subprocess.CompletedProcess(
            ["git"],
            returncode=0,
            stdout=(blob_sha + "\n").encode("ascii"),
            stderr=b"",
        )
        with mock.patch("lts_fleet.backends.subprocess.run", return_value=fake_git):
            with self.assertRaises((TimeoutError, RuntimeError, OSError)):
                inject_transfer_batch_blobs(oma_dir, transfer_batch, expected_problem_id="P1")
        self.assertEqual(queue_tsv.read_text(encoding="utf-8"), orig_queue)

    def test_lock_helpers_respect_15s_grace_for_empty_and_corrupt_files(self) -> None:
        self.cfg.paths.claims_dir.mkdir(parents=True, exist_ok=True)
        self.cfg.paths.daemons_dir.mkdir(parents=True, exist_ok=True)
        prov_lock = self.cfg.paths.claims_dir / ".provision.lock"
        ctl_lock = self.cfg.paths.daemons_dir / daemon_ctl._CTL_LOCK_NAME
        eight_sec_ago = time.time() - 8.0

        for payload in (b"", b"{corrupt"):
            prov_lock.write_bytes(payload)
            os.utime(prov_lock, (eight_sec_ago, eight_sec_ago))
            is_live, _lp, exists = _is_provision_lock_live(self.cfg)
            self.assertTrue(exists)
            self.assertTrue(is_live, f"_is_provision_lock_live treated 8s-old {payload!r} as stale")

            ctl_lock.write_bytes(payload)
            os.utime(ctl_lock, (eight_sec_ago, eight_sec_ago))
            with self.assertRaises(TimeoutError, msg=f"_daemon_ctl_lock reaped 8s-old {payload!r}"):
                with daemon_ctl._daemon_ctl_lock(self.cfg, timeout_sec=0.5):
                    pass
            self.assertEqual(ctl_lock.read_bytes(), payload)


class TestPhase2JsSerializerRoundTrip(unittest.TestCase):
    def test_app_js_settings_and_pairing_serializers(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node executable not available")

        app_js = (REPO_ROOT / "lts_fleet" / "web" / "app.js").read_text(encoding="utf-8")
        funcs = [
            _extract_js_function(app_js, name)
            for name in (
                "cloneJson",
                "esc",
                "getValidPoolEfforts",
                "effortLabel",
                "countPoolWorkers",
                "makeDefaultPool",
                "validateAndCollectPools",
                "normalizePoolForEditor",
                "toEditablePoolWithBaseline",
                "getHarnessModelCatalog",
                "getEffortsForHarnessModel",
                "buildModelOptionsHtml",
                "buildEffortOptionsHtml",
                "syncHarnessModelEffortPair",
                "populateSettingsForm",
                "readSettingsFormPayload",
                "shellQuotePosix",
                "shellQuotePowerShell",
                "isRedactedTokenValue",
                "buildCompileWorkerPairCommands",
            )
        ]

        harness = (
            """
const assert = require("assert");
const REDACTED_SENTINEL = "[REDACTED]";
const domValues = {};
const domChecked = {};
const state = {
  settings: { config_version: "v1", config: {} },
  settingsPools: [],
  settingsRedactedNodeIds: new Set(),
  settingsTouchedBackendNodes: false,
};
const hasEl = (id) => Object.prototype.hasOwnProperty.call(domValues, id) || Object.prototype.hasOwnProperty.call(domChecked, id);
const $ = () => null;
const getVal = (id, fallback = "") => Object.prototype.hasOwnProperty.call(domValues, id) ? String(domValues[id]) : String(fallback);
const setVal = (id, val) => { domValues[id] = String(val ?? ""); };
const getChecked = (id, fallback = false) => Object.prototype.hasOwnProperty.call(domChecked, id) ? Boolean(domChecked[id]) : Boolean(fallback);
const setChecked = (id, val) => { domChecked[id] = Boolean(val); };
const numOrRaw = (id, fallback) => {
  if (!hasEl(id)) return fallback;
  const raw = String(domValues[id] ?? "").trim();
  return raw === "" ? "" : Number(raw);
};
const setBackendProviderValue = (v) => setVal("set-backend-provider", v);
const POOL_NAME_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const VALID_POOL_EFFORTS = ["default", "low", "medium", "high", "xhigh", "max", "ultra", "persistent"];
const EFFORT_LABELS = { default: "App default", low: "Low", medium: "Medium", high: "High", xhigh: "Extra High (xhigh)", max: "Max", ultra: "Ultra", persistent: "Persistent" };
const EFFORT_UNSUPPORTED_HARNESSES = new Set(["gemini-cli", "grok-build"]);
const getPoolBounds = (field, fallbackMin, fallbackMax) => {
  const b = state.settings && state.settings.validation_bounds && state.settings.validation_bounds.pools && state.settings.validation_bounds.pools[field];
  return {
    min: b && Number.isFinite(Number(b.min)) ? Number(b.min) : fallbackMin,
    max: b && Number.isFinite(Number(b.max)) ? Number(b.max) : fallbackMax,
  };
};
const renderSettingsPools = () => {};
const syncLocalOnlyControlsVisibility = () => {};
const syncPoolsFromDom = () => state.settingsPools;
const clearFieldErrors = () => {};
const showFieldErrors = (errs) => { throw new Error("unexpected field errors: " + JSON.stringify(errs)); };
const toggleHidden = () => {};
const toast = () => {};
"""
            + "\n".join(funcs)
            + """
// 1. Empty backend.nodes stays [] on populate and when textarea is cleared
populateSettingsForm({
  config: {
    schema_version: 2,
    github_handle: "alice",
    aggressiveness: "balanced",
    pools: [
      {
        name: "alpha",
        harness: "codex",
        model: "gpt-test",
        effort: "xhigh",
        workers: 2,
        worker_names: ["alpha", "beta"],
        tier: "any",
        on_quota_hit: "cooldown_and_shift",
        node_affinity: "any",
      },
    ],
    backend: { provider: "local", fallback_local: true, nodes: [] },
  },
});
assert.deepStrictEqual(JSON.parse(domValues["set-backend-nodes-json"]), []);
domValues["set-backend-nodes-json"] = "";
const payload = readSettingsFormPayload();
assert.ok(payload, "readSettingsFormPayload returned null");
assert.deepStrictEqual(payload.backend.nodes, []);

// 2. Pool row preserves effort and custom worker_names across round-trip
assert.strictEqual(payload.pools.length, 1);
assert.strictEqual(payload.pools[0].effort, "xhigh");
assert.deepStrictEqual(payload.pools[0].worker_names, ["alpha", "beta"]);

// 3. Empty pairing code omits --token
const cmds = buildCompileWorkerPairCommands("", false);
for (const key of ["pairCmd", "pairPsCmd", "lanCmd", "lanPsCmd"]) {
  assert.ok(!String(cmds[key]).includes("--token"), `${key} unexpectedly included --token: ${cmds[key]}`);
}
console.log("JS_SERIALIZER_OK");
"""
        )

        proc = subprocess.run(
            [node_bin, "-"],
            input=harness,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        self.assertIn("JS_SERIALIZER_OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
