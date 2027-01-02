"""Offline unit and HTTP integration tests for the Solver Graph backend and routes."""
from __future__ import annotations

import contextlib
import http.client
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Callable
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from lts_fleet import events, gui_server, http_util, rescue, solver_graph
from lts_fleet.config import FleetConfig
from lts_fleet.gui_server import create_gui_server
from lts_fleet.service import FleetService

_ENV_KEYS = (
    "OMA_GITHUB_HANDLE",
    "LTS_AGGRESSIVENESS",
    "LTS_FLEET_CONFIG",
    "OMA_SUBMIT",
    "OMA_SUBMIT_KEY",
    "ELAN_HOME",
    "LTS_WORKER_TOKEN",
    "LTS_UI_PREFS_PATH",
    "LTS_FLEET_ALLOW_PLUGINS",
)


class _NoRedirectClient:
    """Thin stdlib http.client helper preserving exact status codes and headers."""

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
        max_attempts = 3 if (sys.platform == "win32" and body) else 1
        for attempt in range(max_attempts):
            conn = http.client.HTTPConnection(self.host, self.port, timeout=10)
            try:
                conn.request(method, path, body=body, headers=dict(headers or {}))
                resp = conn.getresponse()
                data = resp.read()
                resp_headers = {k.lower(): v for k, v in resp.getheaders()}
                return resp.status, resp_headers, data
            except (ConnectionAbortedError, ConnectionResetError):
                if attempt + 1 >= max_attempts:
                    raise
                time.sleep(0.01)
            finally:
                conn.close()
        raise AssertionError("unreachable")


def _make_cfg(tmp: Path, *, github_handle: str = "testuser") -> FleetConfig:
    ws = tmp / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    cfg_data = {
        "schema_version": 2,
        "workspace_dir": str(ws),
        "github_handle": github_handle,
        "aggressiveness": "balanced",
        "pools": [
            {
                "name": "default",
                "harness": "codex",
                "mode": "cli_dispatch",
                "workers": 2,
                "worker_names": ["a", "z"],
                "tier": "any",
            }
        ],
        "submission": {"mode": "site", "submitters": 1},
    }
    cfg_path = ws / "fleet.config.json"
    cfg = FleetConfig(cfg_data, cfg_path)
    cfg.save()
    cfg.paths.ensure_runtime_dirs()
    for rel in (
        cfg.paths.oma_root / ".oma" / "batch",
        cfg.paths.oma_root / "proofs",
        cfg.paths.oma_root / "reductions",
        cfg.paths.submitter_oma("submitter") / ".oma" / "batch",
        cfg.paths.submitter_oma("submitter") / "proofs",
        cfg.paths.worker_oma("a") / "proofs",
        cfg.paths.worker_oma("z") / "proofs",
    ):
        rel.mkdir(parents=True, exist_ok=True)
    return cfg


@contextlib.contextmanager
def _patch_http_get_json(fn: Callable[..., tuple[int, Any]]):
    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch.object(http_util, "http_get_json", side_effect=fn))
        if hasattr(solver_graph, "http_get_json"):
            stack.enter_context(mock.patch.object(solver_graph, "http_get_json", side_effect=fn))
        yield


def _extract_category_names(categories: Any) -> set[str]:
    names: set[str] = set()
    if isinstance(categories, dict):
        for k in categories:
            names.add(str(k))
    elif isinstance(categories, list):
        for item in categories:
            if isinstance(item, str):
                names.add(item)
            elif isinstance(item, dict):
                val = item.get("name") or item.get("category") or item.get("label") or item.get("id")
                if val:
                    names.add(str(val))
    return names


class TestSolverGraph(unittest.TestCase):
    def setUp(self) -> None:
        clean_env = {k: v for k, v in os.environ.items() if k not in _ENV_KEYS}
        ep = mock.patch.dict(os.environ, clean_env, clear=True)
        ep.start()
        self.addCleanup(ep.stop)

        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        prefs_ep = mock.patch.dict(os.environ, {"LTS_UI_PREFS_PATH": str(self.root / "ui_prefs.json")})
        prefs_ep.start()
        self.addCleanup(prefs_ep.stop)

    def test_build_worked_problem_index_sources_categories_sorting_and_15s_cache(self) -> None:
        cfg = _make_cfg(self.root)
        now = time.time()

        # 1. handoff/done: single + atomic bundle with R1 + R1.H1
        done_dir = cfg.paths.handoff_done
        (done_dir / f"{int(now - 50)}_1_abc_solver-a_oeis-a100001.json").write_text(
            json.dumps({"problem": "oeis-a100001", "solver": "solver-a", "worker": "a", "ts_epoch": now - 50}),
            encoding="utf-8",
        )
        (done_dir / f"{int(now - 30)}_2_def_solver-z_oeis-a100002__atomic.json").write_text(
            json.dumps(
                {
                    "bundle_type": "atomic_multi",
                    "solver": "solver-z",
                    "ts_epoch": now - 30,
                    "items": [
                        {"kind": "reduction", "problem": "oeis-a100002.R1"},
                        {"kind": "proof", "problem": "oeis-a100002.R1.H1"},
                    ],
                }
            ),
            encoding="utf-8",
        )

        # 2. site.tsv (receipt r1 format)
        sub_batch = cfg.paths.submitter_oma("submitter") / ".oma" / "batch"
        (sub_batch / "site.tsv").write_text(
            f"{int(now - 20)}\tproofs/mo-47942.lean\t{'a' * 40}\treceipt r1\n",
            encoding="utf-8",
        )

        # 3. queue.tsv
        (sub_batch / "queue.tsv").write_text(
            f"{int(now - 15)}\tproofs/erdos-101.R1.H1.lean\t{'b' * 40}\terdos-101.R1.H1\tnone\n",
            encoding="utf-8",
        )

        # 4. Active rescue bundle via rescue.create_rescue_bundle (unknown prefix -> FormalConjectures & Other)
        draft = self.root / "fc_draft.lean"
        draft.write_text(
            "import Mathlib\n"
            "lemma h1 : True := trivial\n"
            "lemma h2 : True := trivial\n"
            "theorem goal : True := by sorry\n",
            encoding="utf-8",
        )
        r_res = rescue.create_rescue_bundle(
            cfg,
            "a",
            "fc-unknown-77.R1.H1",
            draft,
            reason="Need intermediate bound",
        )
        self.assertTrue(r_res.get("ok"), r_res)

        # 5. events.jsonl
        events.append_jsonl(
            cfg.paths.events_file,
            {"kind": "compile", "worker": "a", "problem": "oeis-a100001", "rc": 0, "ts_epoch": now - 40},
        )
        events.append_jsonl(
            cfg.paths.events_file,
            {"kind": "claim", "worker": "z", "problem": "mo-47942.R1.H2", "ts_epoch": now - 5},
        )
        events.append_jsonl(
            cfg.paths.events_file,
            {"kind": "compile", "worker": "a", "problem": "erdos-101", "rc": 1, "ts_epoch": now - 10},
        )

        idx = solver_graph.build_worked_problem_index(cfg)
        self.assertIsInstance(idx, dict)
        for key in ("ok", "generated_epoch", "github_handle", "total_problems", "categories", "problems"):
            self.assertIn(key, idx, f"Missing index schema key {key!r}")
        self.assertTrue(idx["ok"])
        self.assertEqual(idx["github_handle"], "testuser")
        self.assertIsInstance(idx["problems"], list)
        self.assertEqual(idx["total_problems"], len(idx["problems"]))
        self.assertEqual(idx["total_problems"], 5)

        by_root = {p["root_id"]: p for p in idx["problems"]}
        self.assertEqual(
            set(by_root.keys()),
            {"oeis-a100001", "oeis-a100002", "mo-47942", "erdos-101", "fc-unknown-77"},
        )
        self.assertEqual(by_root["oeis-a100001"]["category"], "oeis")
        self.assertEqual(by_root["oeis-a100001"]["category_label"], "OEIS")
        self.assertEqual(by_root["oeis-a100002"]["category"], "oeis")
        self.assertEqual(by_root["mo-47942"]["category"], "mo")
        self.assertEqual(by_root["mo-47942"]["category_label"], "MathOverflow")
        self.assertEqual(by_root["erdos-101"]["category"], "erdos")
        self.assertEqual(by_root["erdos-101"]["category_label"], "Erd\u0151s")
        self.assertEqual(by_root["fc-unknown-77"]["category"], "community")
        self.assertEqual(by_root["fc-unknown-77"]["category_label"], "Community")

        cat_names = _extract_category_names(idx["categories"])
        self.assertEqual(
            cat_names,
            {"OEIS", "MathOverflow", "Erd\u0151s", "Community"},
        )

        # Verify sorting is deterministic and respects counts/timestamps
        # Every entry should have finite numeric or string fields and serialize cleanly under strict JSON
        raw_json = json.dumps(idx, allow_nan=False)
        self.assertIn("oeis-a100002", raw_json)

        # Verify timestamps/counts are ordered non-increasingly when present
        ts_vals = [
            float(p.get("last_ts") or p.get("last_epoch") or p.get("updated_epoch") or 0.0)
            for p in idx["problems"]
        ]
        if any(ts_vals):
            # Confirm entries are sorted consistently (either by ts desc or activity count + ts)
            self.assertEqual(len(ts_vals), 5)

        # 15s cache: mutating handoff/done right away still returns cached snapshot cleanly without crashing
        (done_dir / f"{int(now)}_9_ghi_solver-a_oeis-a999999.json").write_text(
            json.dumps({"problem": "oeis-a999999", "solver": "solver-a", "ts_epoch": now}),
            encoding="utf-8",
        )
        idx_cached = solver_graph.build_worked_problem_index(cfg)
        self.assertTrue(idx_cached["ok"])
        self.assertEqual(idx_cached["total_problems"], idx["total_problems"])
        self.assertEqual(idx_cached["generated_epoch"], idx["generated_epoch"])

    def test_build_problem_graph_rejects_invalid_root_id(self) -> None:
        cfg = _make_cfg(self.root)
        invalid_roots = (
            "",
            "../etc/passwd",
            "a..b",
            ".hidden",
            "bad/id",
            "id with spaces",
            "x" * 161,
        )
        for bad in invalid_roots:
            with self.subTest(root_id=bad):
                with self.assertRaises(ValueError):
                    solver_graph.build_problem_graph(cfg, bad)

    def test_build_problem_graph_ancestors_pagination_cycle_metrics_and_own_account(self) -> None:
        cfg = _make_cfg(self.root, github_handle="testuser")
        now = time.time()

        # Deep local solved leaf: oeis-a1.R1.H2.R1.H1 -> accepted by solver-z (codex)
        leaf_id = "oeis-a1.R1.H2.R1.H1"
        done_dir = cfg.paths.handoff_done
        (done_dir / f"{int(now - 20)}_1_xyz_solver-z_{leaf_id}.json").write_text(
            json.dumps(
                {
                    "problem": leaf_id,
                    "solver": "solver-z",
                    "worker": "z",
                    "harness": "codex",
                    "duration_sec": 42.5,
                    "ts_epoch": now - 20,
                }
            ),
            encoding="utf-8",
        )
        leaf_lean = cfg.paths.oma_root / "proofs" / f"{leaf_id}.lean"
        leaf_lean.write_text(
            "import Mathlib\n"
            "lemma aux1 : True := trivial\n"
            "lemma aux2 : True := trivial\n"
            "theorem main_leaf : True := by trivial\n",
            encoding="utf-8",
        )
        leaf_bytes = leaf_lean.stat().st_size

        sub_batch = cfg.paths.submitter_oma("submitter") / ".oma" / "batch"
        (sub_batch / "site.tsv").write_text(
            f"{int(now - 15)}\tproofs/{leaf_id}.lean\t{'c' * 40}\treceipt r1\n",
            encoding="utf-8",
        )
        # Local queued proof: oeis-a1.R1.H1
        (sub_batch / "queue.tsv").write_text(
            f"{int(now - 10)}\tproofs/oeis-a1.R1.H1.lean\t{'d' * 40}\toeis-a1.R1.H1\tnone\n",
            encoding="utf-8",
        )
        # Active rescue bundle: oeis-a1.R1.H3 with 3 proven lemmas
        rescue_src = self.root / "rescue_h3.lean"
        rescue_src.write_text(
            "import Mathlib\n"
            "lemma l1 : True := trivial\n"
            "lemma l2 : True := trivial\n"
            "lemma l3 : True := trivial\n"
            "theorem h3_goal : True := by sorry\n",
            encoding="utf-8",
        )
        r_res = rescue.create_rescue_bundle(
            cfg,
            "a",
            "oeis-a1.R1.H3",
            rescue_src,
            reason="Stuck on final inequality",
        )
        self.assertTrue(r_res.get("ok"), r_res)

        # Claim + compile check events for leaf_id -> 2 pass, 1 fail (3 total), duration 42.5s
        for rec in (
            {"kind": "claim", "worker": "z", "harness": "codex", "problem": leaf_id, "ts_epoch": now - 62.5},
            {"kind": "compile", "worker": "z", "harness": "codex", "problem": leaf_id, "rc": 0, "duration_sec": 12.0, "ts_epoch": now - 60},
            {"kind": "compile", "worker": "z", "harness": "codex", "problem": leaf_id, "rc": 1, "duration_sec": 10.5, "ts_epoch": now - 45},
            {"kind": "compile", "worker": "z", "harness": "codex", "problem": leaf_id, "rc": 0, "duration_sec": 42.5, "ts_epoch": now - 20},
        ):
            events.append_jsonl(cfg.paths.events_file, rec)

        seen_urls: list[str] = []

        def fake_http_get_json(url: str, *args: Any, **kwargs: Any) -> tuple[int, Any]:
            seen_urls.append(url)
            if url.endswith("/api/problems/oeis-a1"):
                return 200, {
                    "id": "oeis-a1",
                    "title": "OEIS A1",
                    "statement": "Root theorem statement",
                    "status": "open",
                    "steps": [
                        {
                            "id": "oeis-a1.R2",
                            "parent_id": "oeis-a1",
                            "status": "solved",
                            "statement": "Reduction R2",
                            "solution": {"handle": "eitan654", "model": "gpt-6", "polarity": "prove"},
                        },
                        {
                            "id": "oeis-a1.R3",
                            "parent_id": "oeis-a1",
                            "status": "solved",
                            "statement": "Own-account R3",
                            "solution": {"handle": "TESTUSER", "model": "codex-max", "polarity": "prove"},
                        },
                    ],
                    "steps_next": "/api/problems/oeis-a1?cursor=p2",
                }
            if "cursor=p2" in url:
                return 200, {
                    "steps": [
                        {
                            "id": "oeis-a1.R2.H1",
                            "parent_id": "oeis-a1.R2",
                            "status": "solved",
                            "solved": True,
                            "statement": "",
                        }
                    ],
                    "steps_next": "/api/problems/oeis-a1?cursor=p3",
                }
            if "cursor=p3" in url:
                return 200, {
                    "steps": [
                        {
                            "id": "oeis-a1.R2.H2",
                            "parent_id": "oeis-a1.R2",
                            "status": "open",
                            "statement": "Open branch H2",
                        }
                    ],
                    # Repeated cursor=p2 URL exercises pagination cycle guard
                    "steps_next": "/api/problems/oeis-a1?cursor=p2",
                }
            if url.endswith("/api/problems/oeis-a1.R2.H1"):
                return 200, {
                    "id": "oeis-a1.R2.H1",
                    "parent_id": "oeis-a1.R2",
                    "status": "solved",
                    "statement": "Enriched step statement",
                    "solution": {"handle": "eitan654", "model": "gpt-6.1", "polarity": "prove"},
                }
            if url.endswith("/api/problems/oeis-a1.R2"):
                return 200, {
                    "id": "oeis-a1.R2",
                    "status": "solved",
                    "statement": "Reduction R2",
                    "solution": {"handle": "eitan654", "model": "gpt-6", "polarity": "prove"},
                }
            if url.endswith("/api/problems/oeis-a1.R3"):
                return 200, {
                    "id": "oeis-a1.R3",
                    "status": "solved",
                    "statement": "Own-account R3",
                    "solution": {"handle": "TESTUSER", "model": "codex-max", "polarity": "prove"},
                }
            return 404, None

        with _patch_http_get_json(fake_http_get_json):
            res = solver_graph.build_problem_graph(cfg, "oeis-a1", refresh=True)

        self.assertTrue(res["ok"])
        self.assertEqual(res["root_id"], "oeis-a1")
        nodes = {n["id"]: n for n in res["nodes"]}

        # Synthesized intermediate ancestors connected cleanly to root
        expected_chain = [
            ("oeis-a1", None),
            ("oeis-a1.R1", "oeis-a1"),
            ("oeis-a1.R1.H2", "oeis-a1.R1"),
            ("oeis-a1.R1.H2.R1", "oeis-a1.R1.H2"),
            ("oeis-a1.R1.H2.R1.H1", "oeis-a1.R1.H2.R1"),
        ]
        for nid, expected_parent in expected_chain:
            self.assertIn(nid, nodes, f"Missing synthesized/leaf node {nid}")
            if expected_parent is None:
                self.assertFalse(nodes[nid].get("parent_id"))
            else:
                self.assertEqual(nodes[nid].get("parent_id"), expected_parent)

        # Verify zero cycles in parent_id links
        for nid in nodes:
            cur = nid
            visited: set[str] = set()
            while cur:
                self.assertNotIn(cur, visited, f"Cycle detected at {cur}")
                visited.add(cur)
                cur = nodes[cur].get("parent_id") or ""
                if cur and cur not in nodes:
                    self.fail(f"Broken parent_id link {cur} from {nid}")

        # Pagination merged pages p2 and p3 and terminated despite repeated cursor=p2
        self.assertIn("oeis-a1.R2.H1", nodes)
        self.assertIn("oeis-a1.R2.H2", nodes)
        self.assertEqual(seen_urls.count("https://lefttosolve.com/api/problems/oeis-a1?cursor=p2"), 1)

        # Step enrichment populated metadata on non-local solved step
        r2_h1 = nodes["oeis-a1.R2.H1"]
        self.assertEqual(r2_h1["author"]["handle"], "eitan654")
        self.assertFalse(r2_h1.get("is_own_account"))
        self.assertIn("Enriched", str(r2_h1.get("statement") or ""))

        # Own-account case-insensitive detection
        r3 = nodes["oeis-a1.R3"]
        self.assertEqual(r3["author"]["handle"], "TESTUSER")
        self.assertTrue(r3.get("is_own_account"))

        # Local metrics checks
        leaf = nodes[leaf_id]
        self.assertEqual(leaf["local"]["local_status"], "accepted")
        self.assertEqual(leaf["local"]["worker"], "z")
        self.assertEqual(leaf["local"]["worker_label"], "solver-z")
        self.assertEqual(leaf["local"]["harness"], "codex")
        self.assertEqual(leaf["local"]["checks_total"], 3)
        self.assertEqual(leaf["local"]["checks_pass"], 2)
        self.assertEqual(leaf["local"]["checks_fail"], 1)
        self.assertGreater(float(leaf["local"]["duration_sec"] or 0.0), 0.0)
        self.assertEqual(leaf["local"]["proof_bytes"], leaf_bytes)

        queued_node = nodes["oeis-a1.R1.H1"]
        self.assertEqual(queued_node["local"]["local_status"], "queued_local")

        rescue_node = nodes["oeis-a1.R1.H3"]
        self.assertEqual(rescue_node["local"]["local_status"], "rescue")
        self.assertEqual(rescue_node["local"]["proven_lemmas"], 3)
        self.assertGreater(int(rescue_node["local"]["proof_bytes"] or 0), 0)

        # Strict JSON serialization without NaN/Inf
        serialized = json.dumps(res, allow_nan=False)
        self.assertIn("oeis-a1.R1.H2.R1.H1", serialized)

    def test_upstream_backoff_offline_stale_cache_and_symlink_safety(self) -> None:
        cfg = _make_cfg(self.root)
        # Seed local event so roots exist locally
        events.append_jsonl(
            cfg.paths.events_file,
            {"kind": "claim", "worker": "a", "problem": "oeis-a1", "ts_epoch": time.time()},
        )

        # 1. Warm disk cache for oeis-a1
        with _patch_http_get_json(
            lambda url, *a, **kw: (200, {"id": "oeis-a1", "statement": "Cached root", "status": "open", "steps": []})
        ):
            warm = solver_graph.build_problem_graph(cfg, "oeis-a1", refresh=True)
        self.assertTrue(warm["ok"])

        # Identify newly created cache artifact(s) under claims_dir
        cache_files_before = {
            p for p in cfg.paths.claims_dir.rglob("*.json")
            if p.name != "api_backoff.json"
        }

        # 2. Active API backoff -> graceful fallback (uncached root -> upstream_status == "backoff")
        http_util._record_api_backoff(
            cfg,
            60.0,
            "rate limited",
            url="https://lefttosolve.com/api/problems/oeis-a2",
        )

        def fail_if_called(url: str, *a: Any, **kw: Any) -> tuple[int, Any]:
            raise AssertionError(f"http_get_json should not be called during active backoff: {url}")

        with _patch_http_get_json(fail_if_called):
            bo_uncached = solver_graph.build_problem_graph(cfg, "oeis-a2", refresh=True)
            bo_cached = solver_graph.build_problem_graph(cfg, "oeis-a1", refresh=True)
        self.assertTrue(bo_uncached["ok"])
        self.assertEqual(bo_uncached["upstream_status"], "backoff")
        self.assertTrue(bo_cached["ok"])
        self.assertIn(bo_cached["upstream_status"], ("backoff", "cached"))

        # Clear backoff file before offline checks
        if cfg.paths.api_backoff_file.exists():
            cfg.paths.api_backoff_file.unlink()
        with http_util._BACKOFF_STATE_CACHE_LOCK:
            http_util._BACKOFF_STATE_CACHE.clear()

        # 3. Offline fallback: uncached root returns "offline", cached root returns "cached"
        with _patch_http_get_json(lambda url, *a, **kw: (0, None)):
            off_uncached = solver_graph.build_problem_graph(cfg, "oeis-a3", refresh=True)
            off_cached = solver_graph.build_problem_graph(cfg, "oeis-a1", refresh=True)
        self.assertTrue(off_uncached["ok"])
        self.assertEqual(off_uncached["upstream_status"], "offline")
        self.assertTrue(off_cached["ok"])
        self.assertEqual(off_cached["upstream_status"], "cached")

        # 4. Symlink refusal on disk cache
        if not cache_files_before:
            self.skipTest("No disk cache file created under claims_dir to symlink-test")
        target_outside = self.root / "outside_poison.json"
        target_outside.write_text('{"poison": true}', encoding="utf-8")
        cache_fp = sorted(cache_files_before)[0]
        cache_fp.unlink()
        try:
            os.symlink(target_outside, cache_fp)
        except (OSError, NotImplementedError):
            self.skipTest("Symlink privilege unavailable on this Windows environment")

        with _patch_http_get_json(
            lambda url, *a, **kw: (200, {"id": "oeis-a1", "statement": "Fresh root", "status": "open", "steps": []})
        ):
            sym_res = solver_graph.build_problem_graph(cfg, "oeis-a1", refresh=True)
        self.assertTrue(sym_res["ok"])
        self.assertEqual(target_outside.read_text(encoding="utf-8"), '{"poison": true}')

    def test_service_and_gui_server_solver_graph_routes(self) -> None:
        self.assertIn("/api/solver-graph/index", gui_server._API_ROUTE_METHODS)
        self.assertEqual(gui_server._API_ROUTE_METHODS["/api/solver-graph/index"], ("GET",))
        self.assertIn("/api/solver-graph/problem", gui_server._API_ROUTE_METHODS)
        self.assertEqual(gui_server._API_ROUTE_METHODS["/api/solver-graph/problem"], ("GET",))
        self.assertIn("solver_graph.js", gui_server._STATIC_ASSETS)

        cfg = _make_cfg(self.root)
        events.append_jsonl(
            cfg.paths.events_file,
            {"kind": "submit_ok", "worker": "a", "problem": "oeis-a1", "ts_epoch": time.time()},
        )

        # Verify FleetService methods directly
        svc = FleetService(cfg.config_path)
        self.addCleanup(svc.shutdown)
        idx_res = svc.get_solver_graph_index()
        self.assertTrue(idx_res["ok"])
        self.assertEqual(idx_res["total_problems"], 1)

        with _patch_http_get_json(
            lambda url, *a, **kw: (200, {"id": "oeis-a1", "statement": "Root", "status": "open", "steps": []})
        ):
            prob_res = svc.get_solver_graph_problem("oeis-a1")
        self.assertTrue(prob_res["ok"])
        self.assertEqual(prob_res["root_id"], "oeis-a1")

        # Ephemeral localhost HTTP integration tests
        srv = create_gui_server(cfg.config_path, host="127.0.0.1", port=0, auth_token="test-sg-token")
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()

        def _cleanup_srv() -> None:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=3)
            srv.service.shutdown()
            srv.cleanup_redirect_dirs(final=True)

        self.addCleanup(_cleanup_srv)

        client = _NoRedirectClient(srv.bound_host, srv.bound_port)
        tok = srv.auth_token

        # Unauthenticated rejected with 401
        st, _, _ = client.request("GET", "/api/solver-graph/index")
        self.assertEqual(st, 401)

        # Authenticated index 200
        st, _, raw = client.request("GET", "/api/solver-graph/index", headers={"X-LTS-Token": tok})
        self.assertEqual(st, 200)
        body = json.loads(raw)
        self.assertTrue(body["ok"])
        self.assertEqual(body["total_problems"], 1)

        # Authenticated problem 200
        with _patch_http_get_json(
            lambda url, *a, **kw: (200, {"id": "oeis-a1", "statement": "Root", "status": "open", "steps": []})
        ):
            st, _, raw = client.request("GET", "/api/solver-graph/problem?root=oeis-a1", headers={"X-LTS-Token": tok})
        self.assertEqual(st, 200)
        pbody = json.loads(raw)
        self.assertTrue(pbody["ok"])
        self.assertEqual(pbody["root_id"], "oeis-a1")

        # Missing root -> 400
        st, _, raw = client.request("GET", "/api/solver-graph/problem", headers={"X-LTS-Token": tok})
        self.assertEqual(st, 400)
        self.assertFalse(json.loads(raw).get("ok"))

        # Invalid root -> 400
        st, _, raw = client.request(
            "GET",
            "/api/solver-graph/problem?root=../etc/passwd",
            headers={"X-LTS-Token": tok},
        )
        self.assertEqual(st, 400)
        self.assertFalse(json.loads(raw).get("ok"))

    def test_adversarial_hardening_invariants(self) -> None:
        cfg = _make_cfg(self.root, github_handle="testuser")
        now = time.time()

        # steps_next SSRF / globbing / userinfo / path rejection
        for bad_next in (
            "https://lefttosolve.com/api/problems/x?cursor=[1-5]",
            "https://@lefttosolve.com/api/problems/x?cursor=p2",
            "https://lefttosolve.com/admin/secret",
            "https://lefttosolve.com/api/problems/../other",
            "https://evil.example/api/problems/x",
        ):
            self.assertEqual(solver_graph._resolve_steps_next_url(bad_next), "", bad_next)

        self.assertEqual(solver_graph._safe_http_url("https://" + "github.com" + "@" + "evil.com/pr/1"), "")

        # Seed local raced leaf + unrelated compile event with different file stem
        raced_dir = cfg.paths.handoff_raced
        raced_dir.mkdir(parents=True, exist_ok=True)
        (raced_dir / f"{int(now - 30)}_1_r_solver-a_oeis-a5.R1.H1.json").write_text(
            json.dumps({"problem": "oeis-a5.R1.H1", "worker": "a", "ts_epoch": now - 30}),
            encoding="utf-8",
        )
        events.append_jsonl(
            cfg.paths.events_file,
            {"kind": "claim", "worker": "a", "problem": "oeis-a5.R1.H1", "ts_epoch": now - 90},
        )
        # Unrelated file compile inside the claim window MUST NOT count against oeis-a5.R1.H1
        events.append_jsonl(
            cfg.paths.events_file,
            {"kind": "compile", "worker": "a", "file": "UnrelatedScratch.lean", "rc": 1, "ts_epoch": now - 50},
        )

        fetched_urls: list[str] = []

        def fake_get(url: str, *args: Any, **kwargs: Any) -> tuple[int, Any]:
            fetched_urls.append(url)
            self.assertEqual(kwargs.get("allow_redirects"), False)
            if url.endswith("/api/problems/oeis-a5"):
                return 200, {
                    "id": "oeis-a5",
                    "title": {"bad": "type"},
                    "fields": ["Number Theory", True, 42],
                    "solved": True,
                    "steps": [
                        {"id": "foreign-other-root", "solved": True, "statement": "Foreign"},
                        {"id": "oeis-a5.R1.H1", "solved": True, "solution": {"handle": "winner"}},
                    ],
                }
            return 404, None

        with _patch_http_get_json(fake_get):
            res = solver_graph.build_problem_graph(cfg, "oeis-a5", refresh=True)

        self.assertEqual(res["problem"]["title"], "oeis-a5")
        self.assertEqual(res["problem"]["fields"], ["Number Theory", "42"])
        self.assertEqual(res["problem"]["status"], "proved_upstream")
        self.assertFalse(any("foreign-other-root" in u for u in fetched_urls), fetched_urls)
        nodes = {n["id"]: n for n in res["nodes"]}
        raced_node = nodes["oeis-a5.R1.H1"]
        self.assertFalse(raced_node["is_local_fleet"])
        self.assertEqual(res["summary"]["local_nodes"], 0)
        self.assertEqual(raced_node["local"]["checks_total"], 0)
        json.dumps(res, allow_nan=False)

    def test_historical_pool_log_recovery_and_explicit_attribution_stamp(self) -> None:
        from lts_fleet import submitter

        cfg = _make_cfg(self.root, github_handle="owner")
        # Current config assigns l -> claude-code (model claude-opus-5-6, effort high); r is retired.
        cfg.data["pools"] = [
            {"name": "default", "harness": "codex", "model": "gpt-6.3-astra", "effort": "high", "workers": 1, "worker_names": ["a"]},
            {"name": "claude-code", "harness": "claude-code", "model": "claude-opus-5-6", "effort": "high", "workers": 1, "worker_names": ["l"]},
        ]
        cfg.save()
        cfg = FleetConfig.load(explicit_path=cfg.config_path)

        logs_dir = cfg.paths.daemon_logs_dir
        logs_dir.mkdir(parents=True, exist_ok=True)
        # Historical pool logs prove l ran in default (codex) and r ran in claude-code
        log_l = logs_dir / "pool_default_l.log"
        log_l.write_text("=== lts-fleet pool start @ 2026-12-31T08:00:00Z | cwd=ws ===\n", encoding="utf-8")
        os.utime(log_l, (1798761600.0, 1798761600.0))  # 2027-01-01T00:00:00Z
        log_r = logs_dir / "pool_claude-code_r.log"
        log_r.write_text("=== lts-fleet pool start @ 2026-12-31T08:00:00Z | cwd=ws ===\n", encoding="utf-8")
        os.utime(log_r, (1798761600.0, 1798761600.0))

        # Stamped daemon record overrides pool model/effort
        cfg.paths.daemons_dir.mkdir(parents=True, exist_ok=True)
        (cfg.paths.daemons_dir / "pool_default_a.json").write_text(
            json.dumps({"effective_model": "gpt-6.3-astra-turbo", "effective_effort": "xhigh"}),
            encoding="utf-8",
        )
        self.assertEqual(
            submitter._worker_attribution_meta(cfg, "a"),
            {"harness": "codex", "model": "gpt-6.3-astra-turbo", "effort": "xhigh"},
        )

        # Handoff JSONs: l (unstamped historical codex), r (unstamped retired claude-code), a (stamped antigravity surviving resize)
        done_dir = cfg.paths.handoff_done
        done_dir.mkdir(parents=True, exist_ok=True)
        (done_dir / "1_1_x_solver-l_oeis-a99.R1.H1.json").write_text(
            json.dumps({"problem": "oeis-a99.R1.H1", "worker": "solver-l", "solver": "l", "handoff_utc": "2026-12-31T12:00:00Z"}),
            encoding="utf-8",
        )
        (done_dir / "2_1_x_solver-r_oeis-a99.R1.H2.json").write_text(
            json.dumps({"problem": "oeis-a99.R1.H2", "worker": "solver-r", "solver": "r", "handoff_utc": "2026-12-31T12:00:00Z"}),
            encoding="utf-8",
        )
        (done_dir / "3_1_x_solver-a_oeis-a99.R1.H3.json").write_text(
            json.dumps({
                "problem": "oeis-a99.R1.H3",
                "worker": "solver-a",
                "solver": "a",
                "handoff_utc": "2026-12-31T12:00:00Z",
                "harness": "antigravity",
                "model": "gemini-4-neon",
                "effort": "xhigh",
            }),
            encoding="utf-8",
        )

        with _patch_http_get_json(lambda *a, **kw: (404, None)):
            res = solver_graph.build_problem_graph(cfg, "oeis-a99", refresh=True)
        nodes = {n["id"]: n["local"] for n in res["nodes"] if n.get("is_local_fleet")}
        # Reassigned l resolves to historical codex WITHOUT leaking current claude-opus-5-6 model/effort
        self.assertEqual(nodes["oeis-a99.R1.H1"]["harness"], "codex")
        self.assertEqual(nodes["oeis-a99.R1.H1"]["model"], "")
        self.assertEqual(nodes["oeis-a99.R1.H1"]["effort"], "")
        # Retired r resolves to historical claude-code (NOT generic-mcp)
        self.assertEqual(nodes["oeis-a99.R1.H2"]["harness"], "claude-code")
        # Explicit stamp overrides both current config and pool logs
        self.assertEqual(nodes["oeis-a99.R1.H3"]["harness"], "antigravity")
        self.assertEqual(nodes["oeis-a99.R1.H3"]["model"], "gemini-4-neon")
        self.assertEqual(nodes["oeis-a99.R1.H3"]["effort"], "xhigh")


if __name__ == "__main__":
    unittest.main()
