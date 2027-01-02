"""Offline unit and HTTP integration tests for the 3D Star-Cluster Web View backend."""
from __future__ import annotations

import gzip
import http.client
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from lts_fleet import solver_graph, solver_web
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


def _make_cfg(tmp: Path, *, github_handle: str = "testuser", with_data_dirs: bool = True) -> FleetConfig:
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
    if with_data_dirs:
        (cfg.paths.oma_root / "data").mkdir(parents=True, exist_ok=True)
        (cfg.paths.oma_root / "reductions").mkdir(parents=True, exist_ok=True)
    (cfg.paths.claims_dir / "solver_graph_cache").mkdir(parents=True, exist_ok=True)
    return cfg


def _write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")


def _write_json_gz(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(path, "wt", encoding="utf-8") as fh:
        json.dump(payload, fh)


def _worked_entry(
    root_id: str,
    *,
    category: str = "other",
    local_proofs: int = 0,
    local_reductions: int = 0,
    local_queued: int = 0,
    local_rescues: int = 0,
    local_total: int | None = None,
    harnesses: list[str] | None = None,
    workers: list[str] | None = None,
    last_ts_epoch: float = 1000.0,
) -> dict[str, Any]:
    total = (
        local_total
        if local_total is not None
        else (local_proofs + local_reductions + local_queued + local_rescues)
    )
    return {
        "root_id": root_id,
        "category": category,
        "local_proofs": local_proofs,
        "local_reductions": local_reductions,
        "local_queued": local_queued,
        "local_rescues": local_rescues,
        "local_total": total,
        "harnesses": list(harnesses or []),
        "workers": list(workers or []),
        "last_ts_epoch": last_ts_epoch,
    }


def _fake_index(problems: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "ok": True,
        "generated_epoch": 1700000000.0,
        "github_handle": "testuser",
        "total_problems": len(problems),
        "categories": [],
        "problems": problems,
    }


def _seed_rich_workspace(cfg: FleetConfig) -> None:
    data_dir = cfg.paths.oma_root / "data"
    red_dir = cfg.paths.oma_root / "reductions"
    claims_dir = cfg.paths.claims_dir

    # 1. catalog.json: 6 problems across oeis, mo, erdos, arxiv, wp, other
    _write_json(
        data_dir / "catalog.json",
        {
            "problems": [
                {
                    "id": "oeis-a1",
                    "source": "OEIS",
                    "title": "Prime gap conjecture",
                    "fields": ["Number Theory", "Combinatorics"],
                    "kind": "open",
                    "difficulty": 5,
                    "fame": 90,
                },
                {
                    "id": "oeis-a2",
                    "source": "OEIS",
                    "title": "Divisor parity",
                    "fields": ["Number Theory"],
                    "kind": "known",
                    "difficulty": 2,
                    "fame": 40,
                },
                {
                    "id": "mo-47942",
                    "source": "MathOverflow",
                    "title": "Lattice packing bound",
                    "fields": ["Geometry"],
                    "kind": "open",
                    "difficulty": 7,
                    "fame": 75,
                },
                {
                    "id": "erdos-101",
                    "source": "Erdős Problems",
                    "title": "Four-point lines",
                    "fields": ["Combinatorics"],
                    "kind": "open",
                    "difficulty": 6,
                    "fame": 80,
                },
                {
                    "id": "arxiv-2401-0001",
                    "source": "arXiv papers",
                    "title": "Spectral expansion",
                    "fields": ["Analysis"],
                    "kind": "warmup",
                    "difficulty": 3,
                    "fame": 50,
                },
                {
                    "id": "wp-riemann",
                    "source": "Wikipedia",
                    "title": "Zero spacing",
                    "fields": ["Number Theory"],
                    "kind": "open",
                    "difficulty": 10,
                    "fame": 100,
                },
                {
                    "id": "fc-classic-1",
                    "source": "FormalConjectures",
                    "title": "Classic identity",
                    "fields": ["Algebra"],
                    "kind": "open",
                    "difficulty": 4,
                    "fame": 25,
                },
            ]
        },
    )

    # 2. extra.json: opg + community (plus duplicate erdos-101 ignored)
    _write_json(
        data_dir / "extra.json",
        {
            "problems": [
                {
                    "id": "opg-1",
                    "source": "Open Problem Garden",
                    "title": "Coloring planar graphs",
                    "fields": ["Graph Theory"],
                    "kind": "unformalized",
                    "difficulty": 4,
                    "fame": 30,
                },
                {
                    "id": "comm-1",
                    "source": "Community list",
                    "title": "Community puzzle",
                    "fields": ["Logic"],
                    "kind": "unformalized",
                    "difficulty": 2,
                    "fame": 10,
                },
                {
                    "id": "ERDOS-101",
                    "source": "Erdős unformalized",
                    "title": "Duplicate case-insensitive",
                    "fields": ["Wrong Field"],
                    "kind": "unformalized",
                    "difficulty": 1,
                    "fame": 1,
                },
            ]
        },
    )

    # 3. extra2.json: mse + duplicate oeis-a1 ignored
    _write_json(
        data_dir / "extra2.json",
        {
            "sources": ["Mathematics Stack Exchange", "OEIS"],
            "rows": [
                ["mse-123", "Integral convergence", 0, ["Analysis"], None, None, None, 3, 20],
                ["oeis-a1", "Duplicate OEIS entry", 1, ["Wrong"], None, None, None, 1, 1],
            ],
        },
    )

    # 4. cs_lean.json: cs category
    _write_json(
        data_dir / "cs_lean.json",
        {
            "problems": {
                "cs-sat-1": {
                    "title": "Clause width lower bound",
                    "field": "Complexity",
                    "difficulty": 6,
                    "fame": 55,
                }
            }
        },
    )

    # 5. extra3.json.gz: new mo-90001 + duplicate mo-47942 ignored
    _write_json_gz(
        data_dir / "extra3.json.gz",
        {
            "rows": [
                [90001, "Compact cohomology", ["Topology"], None, 42],
                [47942, "Duplicate MO row", ["Wrong"], None, 999],
            ]
        },
    )

    # Upstream reduction files: valid .R1/.R2.H1, ignored non-reduction & dotfile
    (red_dir / "oeis-a2.R1.lean").write_text("-- upstream r1\n", encoding="utf-8")
    (red_dir / "erdos-101.R2.H1.lean").write_text("-- upstream r2\n", encoding="utf-8")
    (red_dir / "mo-90001.R1.lean").write_text("-- upstream mo\n", encoding="utf-8")
    (red_dir / "not-a-reduction.lean").write_text("-- should be ignored\n", encoding="utf-8")
    (red_dir / ".hidden-prob.R1.lean").write_text("-- dotfile ignored\n", encoding="utf-8")

    # Metadata caches
    _write_json(
        claims_dir / "problem_meta_cache.json",
        {
            "comm-cached-1": {
                "val": {
                    "title": "Cached community title",
                    "fields": ["Logic", "Set Theory"],
                    "kind": "open",
                    "difficulty": 5,
                    "fame": 19,
                }
            }
        },
    )
    _write_json(
        claims_dir / "solver_graph_cache" / "oeis-meta-only.json",
        {
            "root_id": "oeis-meta-only",
            "root": {
                "title": "From solver graph cache",
                "fields": ["Number Theory"],
                "kind": "open",
                "difficulty": 4,
                "fame": 12,
            },
        },
    )


class TestSolverWeb(unittest.TestCase):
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

    def test_layer1_categories_schema_counts_dedup_and_strict_json(self) -> None:
        cfg = _make_cfg(self.root)
        _seed_rich_workspace(cfg)

        worked = [
            _worked_entry(
                "oeis-a1",
                category="oeis",
                local_proofs=2,
                harnesses=["codex", "claude-code"],
                workers=["a", "z"],
                last_ts_epoch=500.0,
            ),
            _worked_entry(
                "mo-47942",
                category="mo",
                local_reductions=1,
                harnesses=["antigravity"],
                workers=["a"],
                last_ts_epoch=400.0,
            ),
            _worked_entry(
                "cs-sat-1",
                category="cs",
                local_queued=1,
                harnesses=["codex"],
                last_ts_epoch=300.0,
            ),
            _worked_entry(
                "opg-1",
                category="opg",
                local_rescues=1,
                harnesses=["codex"],
                last_ts_epoch=200.0,
            ),
            # Uncataloged worked problem with metadata cache entry
            _worked_entry(
                "comm-cached-1",
                category="community",
                local_proofs=1,
                harnesses=["claude-code"],
                last_ts_epoch=100.0,
            ),
        ]

        with mock.patch.object(solver_graph, "build_worked_problem_index", return_value=_fake_index(worked)):
            res = solver_web.build_web_view(cfg)

        self.assertEqual(
            set(res.keys()),
            {
                "ok",
                "level",
                "generated_epoch",
                "catalog_loaded",
                "catalog_total",
                "upstream_roots_count",
                "total_worked",
                "nodes",
            },
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["level"], "categories")
        self.assertTrue(res["catalog_loaded"])
        # 7 (catalog) + 2 (extra) + 1 (extra2) + 1 (cs) + 1 (extra3.gz) = 12 unique entries
        self.assertEqual(res["catalog_total"], 12)
        self.assertEqual(res["upstream_roots_count"], 3)
        self.assertEqual(res["total_worked"], 5)

        expected_node_keys = {
            "key",
            "label",
            "total",
            "worked",
            "proved",
            "reduced",
            "queued",
            "rescue",
            "upstream_reduced",
            "known",
            "open",
            "unformalized",
            "field_count",
            "harnesses",
        }
        for node in res["nodes"]:
            self.assertEqual(set(node.keys()), expected_node_keys)

        # Verify exact deterministic sort order: (-worked, -total, label)
        sort_keys = [(-n["worked"], -n["total"], n["label"]) for n in res["nodes"]]
        self.assertEqual(sort_keys, sorted(sort_keys))

        by_key = {n["key"]: n for n in res["nodes"]}
        self.assertEqual(
            set(by_key.keys()),
            {"oeis", "mo", "erdos", "arxiv", "wp", "other", "opg", "community", "mse", "cs"},
        )

        oeis = by_key["oeis"]
        self.assertEqual(oeis["label"], "OEIS")
        self.assertEqual(oeis["total"], 2)
        self.assertEqual(oeis["worked"], 1)
        self.assertEqual(oeis["proved"], 1)
        self.assertEqual(oeis["upstream_reduced"], 1)
        self.assertEqual(oeis["known"], 1)
        self.assertEqual(oeis["open"], 1)
        self.assertEqual(oeis["field_count"], 2)
        self.assertEqual(oeis["harnesses"], {"claude-code": 1, "codex": 1})

        mo = by_key["mo"]
        self.assertEqual(mo["total"], 2)
        self.assertEqual(mo["worked"], 1)
        self.assertEqual(mo["reduced"], 1)
        self.assertEqual(mo["upstream_reduced"], 1)
        self.assertEqual(mo["open"], 1)
        self.assertEqual(mo["unformalized"], 1)

        cs = by_key["cs"]
        self.assertEqual(cs["queued"], 1)
        self.assertEqual(cs["total"], 1)

        opg = by_key["opg"]
        self.assertEqual(opg["rescue"], 1)
        self.assertEqual(opg["unformalized"], 1)

        comm = by_key["community"]
        self.assertEqual(comm["total"], 2)  # comm-1 (catalog) + comm-cached-1 (worked extra)
        self.assertEqual(comm["worked"], 1)
        self.assertEqual(comm["field_count"], 2)  # Logic + Set Theory

        arxiv = by_key["arxiv"]
        self.assertEqual(arxiv["open"], 1)  # warmup counts under open

        # Strict JSON serialization with no NaN/Infinity
        serialized = json.dumps(res, allow_nan=False)
        parsed = json.loads(serialized)
        self.assertEqual(parsed["catalog_total"], 12)

    def test_layer2_fields_multifield_unique_total_and_unclassified_fallback(self) -> None:
        cfg = _make_cfg(self.root)
        _seed_rich_workspace(cfg)

        worked = [
            _worked_entry(
                "oeis-a1",  # in catalog with fields ["Number Theory", "Combinatorics"]
                category="oeis",
                local_proofs=1,
                harnesses=["codex"],
            ),
            _worked_entry(
                "oeis-uncat-999",  # uncataloged and absent from meta caches -> "Unclassified"
                category="oeis",
                local_reductions=1,
                harnesses=["claude-code"],
            ),
            _worked_entry(
                "oeis-meta-only",  # uncataloged but hydrated via solver_graph_cache/*.json -> "Number Theory"
                category="oeis",
                local_queued=1,
                harnesses=["antigravity"],
            ),
        ]

        with mock.patch.object(solver_graph, "build_worked_problem_index", return_value=_fake_index(worked)):
            res = solver_web.build_web_view(cfg, category="oeis")

        self.assertEqual(
            set(res.keys()),
            {
                "ok",
                "level",
                "generated_epoch",
                "category",
                "category_label",
                "total_in_category",
                "worked_in_category",
                "nodes",
            },
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["level"], "fields")
        self.assertEqual(res["category"], "oeis")
        self.assertEqual(res["category_label"], "OEIS")
        # Unique problems in oeis: oeis-a1, oeis-a2, oeis-uncat-999, oeis-meta-only = 4
        # (oeis-a1 belongs to 2 fields, yet total_in_category MUST be 4, not 5)
        self.assertEqual(res["total_in_category"], 4)
        self.assertEqual(res["worked_in_category"], 3)

        by_key = {n["key"]: n for n in res["nodes"]}
        self.assertEqual(set(by_key.keys()), {"Number Theory", "Combinatorics", "Unclassified"})
        self.assertEqual(by_key["Number Theory"]["total"], 3)  # a1, a2, meta-only
        self.assertEqual(by_key["Number Theory"]["worked"], 2)  # a1, meta-only
        self.assertEqual(by_key["Number Theory"]["proved"], 1)
        self.assertEqual(by_key["Number Theory"]["queued"], 1)
        self.assertEqual(by_key["Number Theory"]["upstream_reduced"], 1)  # oeis-a2
        self.assertEqual(by_key["Combinatorics"]["total"], 1)  # a1
        self.assertEqual(by_key["Combinatorics"]["worked"], 1)
        self.assertEqual(by_key["Unclassified"]["total"], 1)  # oeis-uncat-999
        self.assertEqual(by_key["Unclassified"]["worked"], 1)
        self.assertEqual(by_key["Unclassified"]["reduced"], 1)
        self.assertEqual(by_key["Unclassified"]["harnesses"], {"claude-code": 1})

        # Verify field sort order: (-worked, -total, label)
        sort_keys = [(-n["worked"], -n["total"], n["label"]) for n in res["nodes"]]
        self.assertEqual(sort_keys, sorted(sort_keys))
        json.dumps(res, allow_nan=False)

    def test_layer3_problems_retains_all_worked_truncates_catalog_sort_and_full_slice_search(self) -> None:
        cfg = _make_cfg(self.root)
        data_dir = cfg.paths.oma_root / "data"
        red_dir = cfg.paths.oma_root / "reductions"

        catalog_problems: list[dict[str, Any]] = []
        # 120 catalog-only items in ("oeis", "Number Theory")
        for i in range(120):
            catalog_problems.append(
                {
                    "id": f"oeis-cat-{i:03d}",
                    "source": "OEIS",
                    "title": (
                        "NeedleInHaystack unique target"
                        if i == 119
                        else f"Catalog problem {i:03d}"
                    ),
                    "fields": ["Number Theory"],
                    "kind": "known" if i == 110 else ("warmup" if i == 111 else "open"),
                    "difficulty": 1 if i == 119 else 5,
                    "fame": 0 if i == 119 else (200 - i),
                }
            )
        # Mark one low-fame catalog item upstream-reduced so it sorts to the very front of non-worked
        (red_dir / "oeis-cat-118.R1.lean").write_text("-- upstream\n", encoding="utf-8")

        # 65 worked problems (30 matching catalog IDs? No, keep 65 distinct worked IDs + 120 catalog = 185 total)
        worked: list[dict[str, Any]] = []
        for i in range(65):
            worked.append(
                _worked_entry(
                    f"oeis-w-{i:03d}",
                    category="oeis",
                    local_proofs=1 if i % 3 == 0 else 0,
                    local_reductions=1 if i % 3 == 1 else 0,
                    local_queued=1 if i % 3 == 2 else 0,
                    harnesses=["codex"],
                    workers=["a"],
                    last_ts_epoch=float(1000 + (i // 2)),  # ties force secondary sort keys
                )
            )
            catalog_problems.append(
                {
                    "id": f"oeis-w-{i:03d}",
                    "source": "OEIS",
                    "title": f"Worked problem {i:03d}",
                    "fields": ["Number Theory"],
                    "kind": "open",
                    "difficulty": 4,
                    "fame": 10,
                }
            )

        _write_json(data_dir / "catalog.json", {"problems": catalog_problems})

        with mock.patch.object(solver_graph, "build_worked_problem_index", return_value=_fake_index(worked)):
            res = solver_web.build_web_view(cfg, category="oeis", field="Number Theory", cap=50)

        self.assertTrue(res["ok"])
        self.assertEqual(res["level"], "problems")
        self.assertEqual(res["total_in_slice"], 185)
        self.assertEqual(res["worked_count"], 65)
        self.assertEqual(res["upstream_reduced_count"], 1)
        self.assertEqual(res["nebula_cap"], 50)
        self.assertTrue(res["truncated"])
        self.assertEqual(len(res["nodes"]), 115)  # ALL 65 worked + 50 capped catalog

        returned_worked = [n for n in res["nodes"] if n["status"] == "worked"]
        returned_non_worked = [n for n in res["nodes"] if n["status"] != "worked"]
        self.assertEqual(len(returned_worked), 65)
        self.assertEqual(len(returned_non_worked), 50)
        self.assertEqual({n["id"] for n in returned_worked}, {f"oeis-w-{i:03d}" for i in range(65)})

        # Deterministic sort checks
        worked_sort_keys = [
            (
                -n["last_ts_epoch"],
                -n["local_proofs"],
                -n["local_reductions"],
                -n["local_queued"],
                -n["local_rescues"],
                n["id"],
            )
            for n in returned_worked
        ]
        self.assertEqual(worked_sort_keys, sorted(worked_sort_keys))

        non_worked_sort_keys = [
            (
                -int(n["upstream_reduced"]),
                -int(n["kind"] == "known"),
                -int(n["kind"] == "warmup"),
                -int(n["kind"] == "open"),
                -(n["fame"] or 0),
                -(n["difficulty"] or 0),
                n["id"],
            )
            for n in returned_non_worked
        ]
        self.assertEqual(non_worked_sort_keys, sorted(non_worked_sort_keys))
        self.assertEqual(returned_non_worked[0]["id"], "oeis-cat-118")  # upstream first
        self.assertEqual(returned_non_worked[1]["id"], "oeis-cat-110")  # known second
        self.assertEqual(returned_non_worked[2]["id"], "oeis-cat-111")  # warmup third
        self.assertNotIn("oeis-cat-119", {n["id"] for n in returned_non_worked})

        # Full-slice ?q= search matches uncapped low-fame item (both title and ID, case-insensitive)
        with mock.patch.object(solver_graph, "build_worked_problem_index", return_value=_fake_index(worked)):
            q_title = solver_web.build_web_view(
                cfg,
                category="oeis",
                field="Number Theory",
                q="needleinhaystack",
                cap=50,
            )
            q_id = solver_web.build_web_view(
                cfg,
                category="oeis",
                field="Number Theory",
                q="OEIS-CAT-119",
                cap=50,
            )

        for qres in (q_title, q_id):
            self.assertEqual(qres["total_in_slice"], 1)
            self.assertFalse(qres["truncated"])
            self.assertEqual([n["id"] for n in qres["nodes"]], ["oeis-cat-119"])
            json.dumps(qres, allow_nan=False)

    def test_c2_metadata_fallback_without_double_counting(self) -> None:
        cfg = _make_cfg(self.root)
        _write_json(
            cfg.paths.oma_root / "data" / "catalog.json",
            {
                "problems": [
                    {
                        "id": "oeis-a10",
                        "source": "OEIS",
                        "title": "Base problem ten",
                        "fields": ["Number Theory"],
                        "kind": "open",
                        "difficulty": 5,
                        "fame": 60,
                    },
                    {
                        "id": "oeis-a20",
                        "source": "OEIS",
                        "title": "Base problem twenty",
                        "fields": ["Number Theory"],
                        "kind": "open",
                        "difficulty": 6,
                        "fame": 70,
                    },
                ]
            },
        )
        worked = [
            # Only -c2 worked: must claim oeis-a10 slot (no duplicate catalog row) and inherit metadata
            _worked_entry("oeis-a10-c2", category="other", local_proofs=1, harnesses=["codex"], last_ts_epoch=200.0),
            # Both base and -c2 worked: base claims slot, -c2 stays as extra_worked inheriting metadata
            _worked_entry("oeis-a20", category="oeis", local_reductions=1, harnesses=["codex"], last_ts_epoch=300.0),
            _worked_entry("oeis-a20-c2", category="other", local_proofs=1, harnesses=["claude-code"], last_ts_epoch=400.0),
        ]

        with mock.patch.object(solver_graph, "build_worked_problem_index", return_value=_fake_index(worked)):
            l1 = solver_web.build_web_view(cfg)
            l2 = solver_web.build_web_view(cfg, category="oeis")
            l3 = solver_web.build_web_view(cfg, category="oeis", field="Number Theory")

        l1_by_key = {n["key"]: n for n in l1["nodes"]}
        self.assertEqual(set(l1_by_key.keys()), {"oeis"})
        self.assertEqual(l1_by_key["oeis"]["total"], 3)
        self.assertEqual(l1_by_key["oeis"]["worked"], 3)
        self.assertEqual(l1["total_worked"], 3)

        self.assertEqual(l2["total_in_category"], 3)
        self.assertEqual(l2["worked_in_category"], 3)

        self.assertEqual(l3["total_in_slice"], 3)
        self.assertEqual(l3["worked_count"], 3)
        by_id = {n["id"]: n for n in l3["nodes"]}
        self.assertEqual(set(by_id.keys()), {"oeis-a10-c2", "oeis-a20", "oeis-a20-c2"})
        self.assertEqual(by_id["oeis-a10-c2"]["title"], "Base problem ten")
        self.assertEqual(by_id["oeis-a10-c2"]["fame"], 60)
        self.assertEqual(by_id["oeis-a20-c2"]["title"], "Base problem twenty")
        self.assertEqual(by_id["oeis-a20-c2"]["difficulty"], 6)

    def test_missing_data_dir_graceful_fallback(self) -> None:
        cfg = _make_cfg(self.root, with_data_dirs=False)
        worked = [
            _worked_entry(
                "erdos-77",
                category="erdos",
                local_proofs=1,
                harnesses=["codex"],
                last_ts_epoch=1234.0,
            ),
        ]

        with mock.patch.object(solver_graph, "build_worked_problem_index", return_value=_fake_index(worked)):
            l1 = solver_web.build_web_view(cfg)
            l2 = solver_web.build_web_view(cfg, category="erdos")
            l3 = solver_web.build_web_view(cfg, category="erdos", field="Unclassified")

        self.assertTrue(l1["ok"])
        self.assertFalse(l1["catalog_loaded"])
        self.assertEqual(l1["catalog_total"], 0)
        self.assertEqual(l1["upstream_roots_count"], 0)
        self.assertEqual(l1["total_worked"], 1)
        self.assertEqual(len(l1["nodes"]), 1)
        self.assertEqual(l1["nodes"][0]["key"], "erdos")

        self.assertEqual(l2["total_in_category"], 1)
        self.assertEqual([n["key"] for n in l2["nodes"]], ["Unclassified"])

        self.assertEqual(l3["total_in_slice"], 1)
        self.assertEqual(l3["worked_count"], 1)
        self.assertEqual(l3["nodes"][0]["id"], "erdos-77")
        self.assertEqual(l3["nodes"][0]["status"], "worked")
        json.dumps(l3, allow_nan=False)

        # Also verify removing data/ after a cached load invalidates cleanly
        data_dir = cfg.paths.oma_root / "data"
        _write_json(
            data_dir / "catalog.json",
            {"problems": [{"id": "erdos-88", "source": "Erdős Problems", "title": "Temp", "fields": ["GT"]}]},
        )
        with mock.patch.object(solver_graph, "build_worked_problem_index", return_value=_fake_index(worked)):
            loaded = solver_web.build_web_view(cfg)
        self.assertTrue(loaded["catalog_loaded"])
        self.assertEqual(loaded["catalog_total"], 1)

        shutil.rmtree(data_dir)
        with mock.patch.object(solver_graph, "build_worked_problem_index", return_value=_fake_index(worked)):
            cleared = solver_web.build_web_view(cfg)
        self.assertFalse(cleared["catalog_loaded"])
        self.assertEqual(cleared["catalog_total"], 0)
        self.assertEqual(cleared["total_worked"], 1)

    def test_parameter_validation_and_cap_clamping(self) -> None:
        cfg = _make_cfg(self.root)
        with mock.patch.object(solver_graph, "build_worked_problem_index", return_value=_fake_index([])):
            with self.assertRaises(ValueError):
                solver_web.build_web_view(cfg, category="bogus")
            with self.assertRaises(ValueError):
                solver_web.build_web_view(cfg, category=123)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                solver_web.build_web_view(cfg, cap=True)
            with self.assertRaises(ValueError):
                solver_web.build_web_view(cfg, cap=False)
            with self.assertRaises(ValueError):
                solver_web.build_web_view(cfg, cap="abc")  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                solver_web.build_web_view(cfg, cap=float("nan"))  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                solver_web.build_web_view(cfg, cap=float("inf"))  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                solver_web.build_web_view(cfg, field="f" * 161)
            with self.assertRaises(ValueError):
                solver_web.build_web_view(cfg, q="q" * 161)
            with self.assertRaises(ValueError):
                solver_web.build_web_view(cfg, field=42)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                solver_web.build_web_view(cfg, q=42)  # type: ignore[arg-type]

            low = solver_web.build_web_view(cfg, category=" OEIS ", field="Number Theory", cap=5)
            high = solver_web.build_web_view(cfg, category="oeis", field="Number Theory", cap=9999)
            mid = solver_web.build_web_view(cfg, category="oeis", field="Number Theory", cap=250)

        self.assertEqual(low["nebula_cap"], 50)
        self.assertEqual(high["nebula_cap"], 1000)
        self.assertEqual(mid["nebula_cap"], 250)

    def test_gui_server_static_route_and_api_endpoint(self) -> None:
        cfg = _make_cfg(self.root)
        _seed_rich_workspace(cfg)

        # Direct FleetService check
        svc = FleetService(cfg.config_path)
        self.addCleanup(svc.shutdown)
        with mock.patch.object(
            solver_graph,
            "build_worked_problem_index",
            return_value=_fake_index(
                [_worked_entry("oeis-a1", category="oeis", local_proofs=1, harnesses=["codex"])]
            ),
        ):
            svc_res = svc.get_solver_graph_web()
        self.assertTrue(svc_res["ok"])
        self.assertEqual(svc_res["level"], "categories")
        self.assertEqual(svc_res["total_worked"], 1)

        srv = create_gui_server(cfg.config_path, host="127.0.0.1", port=0, auth_token="test-sw-token")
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

        # Static route serves exact solver_web.js without auth
        st, hdrs, raw = client.request("GET", "/static/solver_web.js")
        self.assertEqual(st, 200)
        self.assertIn("javascript", hdrs.get("content-type", ""))
        expected_bytes = (REPO_ROOT / "lts_fleet" / "web" / "solver_web.js").read_bytes()
        self.assertEqual(raw, expected_bytes)

        # Unauthenticated API rejected with 401
        st, _, _ = client.request("GET", "/api/solver-graph/web")
        self.assertEqual(st, 401)

        with mock.patch.object(
            solver_graph,
            "build_worked_problem_index",
            return_value=_fake_index(
                [_worked_entry("oeis-a1", category="oeis", local_proofs=1, harnesses=["codex"])]
            ),
        ):
            # Layer 1 200 OK
            st, _, raw = client.request("GET", "/api/solver-graph/web", headers={"X-LTS-Token": tok})
            self.assertEqual(st, 200)
            body = json.loads(raw)
            self.assertTrue(body["ok"])
            self.assertEqual(body["level"], "categories")
            self.assertEqual(body["total_worked"], 1)

            # Layer 2 200 OK
            st, _, raw = client.request(
                "GET",
                "/api/solver-graph/web?category=oeis",
                headers={"X-LTS-Token": tok},
            )
            self.assertEqual(st, 200)
            body2 = json.loads(raw)
            self.assertTrue(body2["ok"])
            self.assertEqual(body2["level"], "fields")

            # Layer 3 200 OK with cap clamping check
            st, _, raw = client.request(
                "GET",
                "/api/solver-graph/web?category=oeis&field=Number%20Theory&cap=5",
                headers={"X-LTS-Token": tok},
            )
            self.assertEqual(st, 200)
            body3 = json.loads(raw)
            self.assertTrue(body3["ok"])
            self.assertEqual(body3["level"], "problems")
            self.assertEqual(body3["nebula_cap"], 50)

        # Invalid cap -> 400
        st, _, raw = client.request(
            "GET",
            "/api/solver-graph/web?cap=abc",
            headers={"X-LTS-Token": tok},
        )
        self.assertEqual(st, 400)
        self.assertFalse(json.loads(raw).get("ok"))

        # Invalid category -> 400
        st, _, raw = client.request(
            "GET",
            "/api/solver-graph/web?category=bogus",
            headers={"X-LTS-Token": tok},
        )
        self.assertEqual(st, 400)
        self.assertFalse(json.loads(raw).get("ok"))


if __name__ == "__main__":
    unittest.main()
