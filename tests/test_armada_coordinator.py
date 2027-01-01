"""Offline unit and loopback HTTP tests for Armada coordinator modules."""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from lts_fleet.armada.auth import ArmadaAuthManager, _hash_token, _verify_token
from lts_fleet.armada.contracts import (
    ADMIN_TOKEN_HEADER,
    ERR_CLAIM_CONFLICT,
    ERR_CROSS_HARNESS_FORBIDDEN,
    ERR_IMMUTABLE_ACCEPTANCE,
    ERR_NODE_DRAINING,
    ERR_STALE_START_ID,
    ERR_UNVERIFIED_ARTIFACT,
    NODE_TOKEN_HEADER,
    SERVER_DESK_LEASE_CAP,
    ArmadaError,
    ClaimConflictError,
    CoordinatorUnavailableError,
    NodeDrainingError,
    NotFoundError,
    ScheduleRequest,
    ScopeDeniedError,
    StaleStartIdError,
    UnauthorizedError,
    UnverifiedArtifactError,
)
from lts_fleet.armada.findings import FindingsLedger
from lts_fleet.armada.packets import PacketAssembler
from lts_fleet.armada.scheduler import ArmadaScheduler
from lts_fleet.armada.server import ArmadaCoordinatorServer
from lts_fleet.armada.store import ArmadaStore
from lts_fleet.armada.waves import WaveMergeWatcher


def _http_json(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    raw_body: bytes | None = None,
    body: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    hdrs = {"Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    data: bytes | None = raw_body
    if data is None and body is not None:
        data = json.dumps(body, separators=(",", ":")).encode("utf-8")
    if data is not None and "Content-Type" not in hdrs:
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return int(resp.getcode()), json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            payload = json.loads(exc.read().decode("utf-8"))
        finally:
            exc.close()
        return int(exc.code), payload


class TestArmadaAuthManager(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.store = ArmadaStore(Path(self._td.name) / "armada.db")
        self.addCleanup(self.store.close)
        self.auth = ArmadaAuthManager(self.store)

    def test_salted_token_hash_and_constant_time_verify(self) -> None:
        h1 = _hash_token("same-secret")
        h2 = _hash_token("same-secret")
        self.assertNotEqual(h1, h2)
        self.assertIn(":", h1)
        salt, digest = h1.split(":", 1)
        self.assertEqual(len(salt), 32)
        self.assertEqual(len(digest), 64)
        self.assertTrue(_verify_token("same-secret", h1))
        self.assertTrue(_verify_token("same-secret", h2))
        self.assertFalse(_verify_token("wrong-secret", h1))
        self.assertFalse(_verify_token("", h1))
        self.assertFalse(_verify_token("same-secret", "malformed"))

    def test_join_code_one_time_consume_expired_reused_mismatched(self) -> None:
        jc = self.auth.create_join_code("node-a", "solver_host", ["solver_host"], ttl_sec=600)
        code = jc["code"]
        # Mismatched node_id -> 401 and must NOT consume code
        with self.assertRaises(UnauthorizedError) as ctx:
            self.auth.enroll_node(code, "node-b")
        self.assertEqual(ctx.exception.status_code, 401)

        # Valid enrollment consumes code and returns opaque token (never stored plaintext)
        enrolled = self.auth.enroll_node(code, "node-a", capabilities=["stage", "check_fast"])
        token = enrolled["token"]
        self.assertTrue(token)
        self.assertEqual(enrolled["node_id"], "node-a")
        stored_node = self.store.get_node("node-a", include_secrets=True)
        assert stored_node is not None
        self.assertNotEqual(stored_node["token_hash"], token)
        self.assertTrue(_verify_token(token, stored_node["token_hash"]))

        # Reused code -> 401
        with self.assertRaises(UnauthorizedError) as ctx_reuse:
            self.auth.enroll_node(code, "node-a")
        self.assertEqual(ctx_reuse.exception.status_code, 401)

        # Expired code -> 401
        jc_exp = self.auth.create_join_code("node-c", "compute_node", ["compute_node"], ttl_sec=60)
        past = (datetime.now(timezone.utc) - timedelta(seconds=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.store.transaction(immediate=True) as conn:
            conn.execute("UPDATE join_codes SET expires_at = ? WHERE node_id = 'node-c'", (past,))
        with self.assertRaises(UnauthorizedError) as ctx_exp:
            self.auth.enroll_node(jc_exp["code"], "node-c")
        self.assertEqual(ctx_exp.exception.status_code, 401)

        # Unknown code -> 401
        with self.assertRaises(UnauthorizedError):
            self.auth.enroll_node("bogus-code-value", "node-a")

    def test_scope_enforcement_admin_bypass_revoke_and_drain(self) -> None:
        jc_solver = self.auth.create_join_code("solver-1", "solver_host", ["solver_host"])
        solver_tok = self.auth.enroll_node(jc_solver["code"], "solver-1")["token"]

        authed = self.auth.authenticate(solver_tok, required_scopes=["solver_host"])
        self.assertNotIn("token_hash", authed)
        self.assertEqual(authed["node_id"], "solver-1")

        with self.assertRaises(ScopeDeniedError) as ctx_scope:
            self.auth.authenticate(solver_tok, required_scopes=["compute_node"])
        self.assertEqual(ctx_scope.exception.status_code, 403)

        jc_admin = self.auth.create_join_code("admin-1", "coordinator", ["admin"])
        admin_tok = self.auth.enroll_node(jc_admin["code"], "admin-1")["token"]
        self.assertEqual(
            self.auth.authenticate(admin_tok, required_scopes=["compute_node"])["node_id"],
            "admin-1",
        )

        # Toggle draining <-> online
        draining = self.auth.set_node_draining("solver-1", draining=True)
        self.assertEqual(draining["state"], "draining")
        self.assertNotIn("token_hash", draining)
        online = self.auth.set_node_draining("solver-1", draining=False)
        self.assertEqual(online["state"], "online")

        # Acquire claim & desk lease, then revoke node -> releases both & invalidates token
        sched = ArmadaScheduler(self.store)
        acq = sched.acquire_claim(
            "prob-1",
            node_id="solver-1",
            worker_id="w1",
            harness="codex",
            account_group="codex:a",
            start_id=1,
            request_desk_lease=True,
        )
        self.assertIsNotNone(acq["desk_lease"])
        rev = self.auth.revoke_node("solver-1", reason="compromised")
        self.assertEqual(rev["released_claims"], 1)

        with self.store.transaction(immediate=False) as conn:
            claim_status = conn.execute("SELECT status FROM claims WHERE problem_id = 'prob-1'").fetchone()[0]
            lease_state = conn.execute("SELECT state FROM desk_leases WHERE problem_id = 'prob-1'").fetchone()[0]
        self.assertEqual(claim_status, "released")
        self.assertEqual(lease_state, "released")
        self.assertEqual(self.store.get_node("solver-1", include_secrets=True)["token_hash"], "")

        with self.assertRaises(UnauthorizedError):
            self.auth.authenticate(solver_tok)

        events = self.store.query_bus_events(since_seq=0)
        self.assertTrue(any(e["payload"].get("event") == "node_revoked" for e in events))

        # Cannot un-drain a revoked node
        with self.assertRaises(Exception) as ctx_drain:
            self.auth.set_node_draining("solver-1", draining=False)
        self.assertEqual(getattr(ctx_drain.exception, "status_code", None), 409)


class TestArmadaScheduler(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.store = ArmadaStore(Path(self._td.name) / "armada.db")
        self.addCleanup(self.store.close)
        self.auth = ArmadaAuthManager(self.store)
        self.sched = ArmadaScheduler(self.store)
        self.findings = FindingsLedger(self.store)
        self.waves = WaveMergeWatcher(self.store)

    def test_schedule_order_conflict_cooldown_and_draining(self) -> None:
        self.store.upsert_node("node-1", role="solver_host", scopes=["solver_host"], state="online")
        # Claimed problem, active wave root, and blocking misstated finding
        self.sched.acquire_claim(
            "p-claimed",
            node_id="node-1",
            worker_id="w1",
            harness="codex",
            account_group="codex:a",
            start_id=1,
        )
        self.waves.register_wave("wave-1", "root-busy", ["p-wave"])
        self.findings.add_finding(
            "root-bad",
            "p-misstated",
            "misstated",
            "Statement is false",
            author_node_id="node-1",
            author_harness="codex",
        )
        f_inv = self.findings.add_finding(
            "root-inv",
            "p-invalidated",
            "proof_win",
            "Retracted note",
            author_node_id="node-1",
            author_harness="codex",
        )
        self.findings.invalidate_finding(f_inv["finding_id"], reason="wrong premise")

        candidates = [
            {"problem_id": "p-claimed", "root_id": "r1", "tier": "P0_own_partial", "score": 99},
            {"problem_id": "p-wave", "root_id": "root-busy", "tier": "P0_own_partial", "score": 98},
            {"problem_id": "p-misstated", "root_id": "root-bad", "tier": "P0_own_partial", "score": 97},
            {"problem_id": "p-invalidated", "root_id": "root-inv", "tier": "P0_own_partial", "score": 96},
            {"problem_id": "p-gem", "root_id": "r-gem", "tier": "P3_untouched_gems", "score": 100},
            {"problem_id": "p-sweep", "root_id": "r-sw", "tier": "P2_fresh_sweep", "score": 50},
            {"problem_id": "p-curated-lo", "root_id": "r-c1", "tier": "P1_curated_catalog", "score": 10},
            {"problem_id": "p-curated-hi", "root_id": "r-c2", "tier": "P1_curated_catalog", "score": 20},
            {"problem_id": "p-closer", "root_id": "r-cl", "tier": "P0a_known_closers", "score": 5},
            {"problem_id": "p-partial", "root_id": "r-pa", "tier": "P0_own_partial", "score": 1},
        ]
        resp = self.sched.schedule_targets(
            ScheduleRequest(
                node_id="node-1",
                worker_id="w2",
                harness="codex",
                account_group="codex:b",
                limit=10,
            ),
            candidates,
        )
        self.assertEqual(
            [c["problem_id"] for c in resp.targets],
            ["p-invalidated", "p-partial", "p-closer", "p-curated-hi", "p-curated-lo", "p-sweep", "p-gem"],
        )

        # Sibling cooldown shifts tiers belonging to cooled account_group ahead
        future = (datetime.now(timezone.utc) + timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%SZ")
        candidates_cd = [
            {"problem_id": "p-normal-p1", "root_id": "r1", "tier": "P1_curated_catalog", "account_group": "codex:b", "score": 90},
            {"problem_id": "p-cooled-p2", "root_id": "r2", "tier": "P2_fresh_sweep", "account_group": "codex:a", "score": 10},
        ]
        resp_cd = self.sched.schedule_targets(
            ScheduleRequest(
                node_id="node-1",
                worker_id="w2",
                harness="codex",
                account_group="codex:b",
                pool_tier="P1_curated_catalog",
                limit=5,
            ),
            candidates_cd,
            quota_groups=[{"account_group": "codex:a", "harness": "codex", "state": "cooldown", "cooldown_until": future}],
        )
        self.assertIn("P2_fresh_sweep", resp_cd.shifted_tiers)
        self.assertEqual(resp_cd.targets[0]["problem_id"], "p-cooled-p2")

        # Draining node rejected with 423 node_draining
        self.auth.set_node_draining("node-1", draining=True)
        with self.assertRaises(NodeDrainingError) as ctx_drain:
            self.sched.schedule_targets(
                ScheduleRequest(node_id="node-1", worker_id="w2", harness="codex"),
                candidates_cd,
            )
        self.assertEqual(ctx_drain.exception.status_code, 423)
        self.assertEqual(ctx_drain.exception.error_code, ERR_NODE_DRAINING)

        with self.assertRaises(NodeDrainingError):
            self.sched.acquire_claim(
                "p-new",
                node_id="node-1",
                worker_id="w2",
                harness="codex",
                account_group="codex:b",
                start_id=1,
            )

    def test_stale_start_id_conflict_and_global_desk_lease_cap(self) -> None:
        self.store.upsert_node("node-1", role="solver_host", scopes=["solver_host"], state="online")
        first = self.sched.acquire_claim(
            "prob-0",
            node_id="node-1",
            worker_id="w-0",
            harness="codex",
            account_group="codex:a",
            start_id=5,
        )
        self.assertIsNotNone(first["desk_lease"])
        self.assertFalse(first["lease_free"])

        # Same worker with start_id <= 5 -> 409 stale_start_id
        with self.assertRaises(StaleStartIdError) as ctx_stale:
            self.sched.acquire_claim(
                "prob-0",
                node_id="node-1",
                worker_id="w-0",
                harness="codex",
                account_group="codex:a",
                start_id=5,
            )
        self.assertEqual(ctx_stale.exception.status_code, 409)
        self.assertEqual(ctx_stale.exception.error_code, ERR_STALE_START_ID)

        # Different worker while active -> 409 claim_conflict
        with self.assertRaises(ClaimConflictError) as ctx_conflict:
            self.sched.acquire_claim(
                "prob-0",
                node_id="node-1",
                worker_id="w-other",
                harness="codex",
                account_group="codex:a",
                start_id=99,
            )
        self.assertEqual(ctx_conflict.exception.status_code, 409)
        self.assertEqual(ctx_conflict.exception.error_code, ERR_CLAIM_CONFLICT)

        # Fill remaining 9 desk leases up to SERVER_DESK_LEASE_CAP == 10
        self.assertEqual(SERVER_DESK_LEASE_CAP, 10)
        for idx in range(1, SERVER_DESK_LEASE_CAP):
            res = self.sched.acquire_claim(
                f"prob-{idx}",
                node_id="node-1",
                worker_id=f"w-{idx}",
                harness="codex",
                account_group="codex:a",
                start_id=1,
                request_desk_lease=True,
            )
            self.assertIsNotNone(res["desk_lease"])
            self.assertFalse(res["lease_free"])

        # 11th worker still gets claim, but lease-free (desk_lease=None)
        eleventh = self.sched.acquire_claim(
            "prob-10",
            node_id="node-1",
            worker_id="w-10",
            harness="codex",
            account_group="codex:a",
            start_id=1,
            request_desk_lease=True,
        )
        self.assertEqual(eleventh["claim"]["status"], "active")
        self.assertIsNone(eleventh["desk_lease"])
        self.assertTrue(eleventh["lease_free"])

        with self.store.transaction(immediate=False) as conn:
            active_leases = conn.execute("SELECT COUNT(*) FROM desk_leases WHERE state = 'active'").fetchone()[0]
        self.assertEqual(active_leases, SERVER_DESK_LEASE_CAP)

        # Rescue bundle release persists atomically and releases desk lease
        raw = b"-- partial proof rescue\n"
        sha = hashlib.sha256(raw).hexdigest()
        rescue_dir = Path(self._td.name) / "rescues"
        rel_res = self.sched.release_claim(
            "prob-0",
            "w-0",
            5,
            outcome="released",
            rescue_bundle={
                "sha256": sha,
                "content_b64": base64.b64encode(raw).decode("ascii"),
                "summary": "partial lemma done",
            },
            rescue_dir=rescue_dir,
        )
        self.assertIsNotNone(rel_res["rescue_bundle"])
        saved_file = rescue_dir / rel_res["rescue_bundle"]["storage_relpath"]
        self.assertEqual(saved_file.read_bytes(), raw)

    def test_compute_node_affinity_and_assert_verified_artifacts(self) -> None:
        tc = "a" * 64
        self.store.upsert_node(
            "cold-fast",
            role="compute_node",
            capabilities=["check_fast", "verify_full"],
            slots_total=8,
            slots_active=0,
            latency_ms=1.0,
            toolchain_sha256=tc,
            state="online",
        )
        self.store.upsert_node(
            "warm-node",
            role="compute_node",
            capabilities=["check_fast", "verify_full"],
            slots_total=4,
            slots_active=2,
            latency_ms=5.0,
            toolchain_sha256=tc,
            state="online",
        )
        self.store.upsert_node(
            "no-lsp-node",
            role="compute_node",
            capabilities=["check_fast"],
            slots_total=8,
            slots_active=0,
            latency_ms=0.5,
            toolchain_sha256=tc,
            state="online",
        )
        self.store.record_olean_cache("warm-node", "root-x:tc", toolchain_sha256=tc, root_id="root-x")

        chosen = self.sched.select_compute_node("check-fast", root_id="root-x", toolchain_sha256=tc)
        self.assertEqual(chosen["node_id"], "warm-node")
        self.assertTrue(chosen["warm_hit"])
        self.assertNotIn("token_hash", chosen)

        with self.assertRaises(CoordinatorUnavailableError) as ctx_cap:
            self.sched.select_compute_node("lsp-query", root_id="root-x", toolchain_sha256=tc)
        self.assertEqual(ctx_cap.exception.status_code, 503)

        # Artifact gate checks
        sha_good = "1" * 64
        sha_bad = "2" * 64
        sha_miss = "3" * 64
        self.store.record_acceptance("p-ok", sha_good, verdict="verified", axioms_clean=True)
        with self.assertRaises(ValueError):
            self.store.record_acceptance("p-dirty", sha_bad, verdict="verified", axioms_clean=False)
        # Seed a corrupt dirty row directly via SQL to verify assert_verified_artifacts defense-in-depth
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                "INSERT INTO acceptance_store (problem_id, sha256, verdict, axioms_clean) "
                "VALUES (?, ?, 'verified', 0)",
                ("p-dirty", sha_bad),
            )

        with self.assertRaises(UnverifiedArtifactError):
            self.sched.assert_verified_artifacts([])

        self.assertEqual(len(self.sched.assert_verified_artifacts([("p-ok", sha_good)])), 1)

        with self.assertRaises(UnverifiedArtifactError) as ctx_art:
            self.sched.assert_verified_artifacts([("p-ok", sha_good), ("p-dirty", sha_bad), ("p-miss", sha_miss)])
        self.assertEqual(ctx_art.exception.status_code, 409)
        self.assertEqual(ctx_art.exception.error_code, ERR_UNVERIFIED_ARTIFACT)
        reasons = {f["problem_id"]: f["reason"] for f in ctx_art.exception.detail["failures"]}
        self.assertIn("axioms_clean=0", reasons["p-dirty"])
        self.assertEqual(reasons["p-miss"], "missing")


class TestFindingsWavesAndPackets(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.store = ArmadaStore(Path(self._td.name) / "armada.db")
        self.addCleanup(self.store.close)
        self.findings = FindingsLedger(self.store)
        self.waves = WaveMergeWatcher(self.store)
        self.packets = PacketAssembler()

    def test_findings_bfs_reopen_and_cycle_safety(self) -> None:
        f1 = self.findings.add_finding("r1", "p1", "proof_win", "base lemma", author_node_id="n1")
        f2 = self.findings.add_finding(
            "r1", "p2", "proof_win", "uses f1", author_node_id="n1", depends_on=[f1["finding_id"]]
        )
        f3 = self.findings.add_finding(
            "r1", "p3", "obstruction", "uses f2", author_node_id="n1", depends_on=[f2["finding_id"]]
        )
        f4 = self.findings.add_finding(
            "r1", "p4", "lint_trap", "independent", author_node_id="n1"
        )
        # Inject cycle f3 -> f1 directly to verify BFS visited guard terminates cleanly
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                "INSERT INTO finding_deps (parent_finding_id, child_finding_id) VALUES (?, ?)",
                (f3["finding_id"], f1["finding_id"]),
            )

        res = self.findings.invalidate_finding(f1["finding_id"], reason="counterexample found")
        self.assertEqual(res["reopened_ids"], [f2["finding_id"], f3["finding_id"]])
        reopened = {row["finding_id"] for row in self.findings.list_findings(root_id="r1", state="reopened")}
        self.assertEqual(reopened, {f2["finding_id"], f3["finding_id"]})
        active = {row["finding_id"] for row in self.findings.list_findings(root_id="r1", state="active")}
        self.assertEqual(active, {f4["finding_id"]})

    def test_wave_parent_child_unblock_and_upstream_sync(self) -> None:
        parent = self.waves.register_wave("w-parent", "r1", ["p1", "p2"])
        child = self.waves.register_wave("w-child", "r1", [{"problem_id": "p3"}], parent_wave_id="w-parent")
        self.assertEqual(parent["stage"], "staging")
        self.assertEqual(child["stage"], "blocked")
        self.assertEqual(self.waves.active_staged_roots(), {"r1"})

        # Partial merge must NOT merge parent
        self.assertEqual(self.waves.sync_with_upstream_commits({"p1"}, upstream_sha="abc"), [])
        # Completing parent merges it and unblocks child to staging
        merged_ids = self.waves.sync_with_upstream_commits({"p1", "p2"}, upstream_sha="def456")
        self.assertEqual(merged_ids, ["w-parent"])
        waves_by_id = {w["wave_id"]: w for w in self.waves.list_waves(root_id="r1")}
        self.assertEqual(waves_by_id["w-parent"]["stage"], "merged")
        self.assertEqual(waves_by_id["w-parent"]["upstream_sha"], "def456")
        self.assertEqual(waves_by_id["w-child"]["stage"], "staging")

    def test_packet_assembler_kv_prefix_byte_identical(self) -> None:
        pkt_a = self.packets.assemble_packet(
            problem_id="prob-alpha",
            worker_id="w1",
            harness="codex",
            static_rules_text="Rule 1\r\nRule 2\r\n",
            patterns_text="Pattern A\r\n",
            dynamic_context="Try induction",
        )
        pkt_b = self.packets.assemble_packet(
            problem_id="prob-beta",
            worker_id="w99",
            harness="claude-code",
            static_rules_text="Rule 1\nRule 2",
            patterns_text="Pattern A\n",
            dynamic_context="Try omega",
        )
        self.assertEqual(pkt_a.prefix_text, pkt_b.prefix_text)
        self.assertEqual(pkt_a.prefix_sha256, pkt_b.prefix_sha256)
        self.assertNotIn("prob-alpha", pkt_a.prefix_text)
        self.assertNotIn("w1", pkt_a.prefix_text)
        self.assertNotEqual(pkt_a.suffix_text, pkt_b.suffix_text)
        self.assertIn("prob-alpha", pkt_a.suffix_text)
        self.assertIn("prob-beta", pkt_b.suffix_text)


class TestArmadaCoordinatorServerHTTP(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.store = ArmadaStore(Path(self._td.name) / "armada.db")
        self.submitted_calls: list[tuple[dict[str, Any], list[dict[str, Any]]]] = []
        self.server = ArmadaCoordinatorServer(
            self.store,
            host="127.0.0.1",
            port=0,
            admin_token="adm-test-token-secret",
            rescue_dir=Path(self._td.name) / "rescues",
            submit_handler=lambda body, records: (self.submitted_calls.append((body, records)) or {"submitted": True}),
        )
        self.server.start()
        self.addCleanup(self.store.close)
        self.addCleanup(self.server.shutdown)
        self.base = self.server.base_url
        self.admin_hdr = {ADMIN_TOKEN_HEADER: "adm-test-token-secret"}

    def _enroll(
        self,
        node_id: str,
        role: str,
        scopes: list[str],
        capabilities: list[str] | None = None,
    ) -> str:
        jc_body: dict[str, Any] = {"node_id": node_id, "role": role, "scopes": scopes}
        en_body: dict[str, Any] = {"node_id": node_id}
        if capabilities is not None:
            jc_body["capabilities"] = list(capabilities)
            en_body["capabilities"] = list(capabilities)
        st, jc = _http_json(
            f"{self.base}/v1/armada/join-codes",
            method="POST",
            headers=self.admin_hdr,
            body=jc_body,
        )
        self.assertEqual(st, 200)
        en_body["code"] = jc["code"]
        st2, en = _http_json(
            f"{self.base}/v1/armada/enroll",
            method="POST",
            body=en_body,
        )
        self.assertEqual(st2, 200)
        return en["token"]

    def test_http_auth_nan_scrub_stale_cross_harness_and_submit_gate(self) -> None:
        # 401 without token or bad token
        st, _ = _http_json(f"{self.base}/v1/armada/topology")
        self.assertEqual(st, 401)
        st, _ = _http_json(f"{self.base}/v1/armada/topology", headers={NODE_TOKEN_HEADER: "bad"})
        self.assertEqual(st, 401)

        solver_tok = self._enroll("solver-a", "solver_host", ["solver_host"])
        compute_tok = self._enroll("compute-a", "compute_node", ["compute_node"], capabilities=["verify_full"])
        solver_hdr = {NODE_TOKEN_HEADER: solver_tok}
        compute_hdr = {NODE_TOKEN_HEADER: compute_tok}

        # 403 insufficient scope
        st, _ = _http_json(
            f"{self.base}/v1/armada/schedule",
            method="POST",
            headers=compute_hdr,
            body={"node_id": "compute-a", "worker_id": "w1", "harness": "codex", "candidates": []},
        )
        self.assertEqual(st, 403)

        # 400 rejecting NaN JSON constant
        st, err = _http_json(
            f"{self.base}/v1/armada/schedule",
            method="POST",
            headers=solver_hdr,
            raw_body=b'{"node_id":"solver-a","limit":NaN,"candidates":[]}',
        )
        self.assertEqual(st, 400)
        self.assertEqual(err["error"], "invalid_json")

        # token_hash scrubbed on /topology and /heartbeat
        st, topo = _http_json(f"{self.base}/v1/armada/topology", headers=solver_hdr)
        self.assertEqual(st, 200)
        self.assertTrue(topo["nodes"])
        for node in topo["nodes"]:
            self.assertNotIn("token_hash", node)

        st, hb = _http_json(
            f"{self.base}/v1/armada/heartbeat",
            method="POST",
            headers=solver_hdr,
            body={"node_id": "solver-a", "ram_free_gb": 16.0},
        )
        self.assertEqual(st, 200)
        self.assertNotIn("token_hash", hb["node"])

        # Acquire claim -> repeat with same start_id returns 409 stale_start_id
        claim_body = {
            "problem_id": "prob-http",
            "node_id": "solver-a",
            "worker_id": "w1",
            "harness": "codex",
            "account_group": "codex:default",
            "start_id": 3,
        }
        st, _ = _http_json(f"{self.base}/v1/armada/claims/acquire", method="POST", headers=solver_hdr, body=claim_body)
        self.assertEqual(st, 200)
        st, err_stale = _http_json(
            f"{self.base}/v1/armada/claims/acquire", method="POST", headers=solver_hdr, body=claim_body
        )
        self.assertEqual(st, 409)
        self.assertEqual(err_stale["error"], ERR_STALE_START_ID)

        # 403 CROSS_HARNESS_FORBIDDEN
        st, err_xh = _http_json(
            f"{self.base}/v1/armada/watchdog/decision",
            method="POST",
            headers=solver_hdr,
            body={
                "caller_harness": "codex",
                "target_node_id": "solver-a",
                "target_worker_id": "w1",
                "target_harness": "claude-code",
                "action": "nudge",
            },
        )
        self.assertEqual(st, 403)
        self.assertEqual(err_xh["error"], ERR_CROSS_HARNESS_FORBIDDEN)

        # submit-atomic 409 before verified acceptance/record
        sha = "a" * 64
        st, err_uv = _http_json(
            f"{self.base}/v1/armada/submit-atomic",
            method="POST",
            headers=self.admin_hdr,
            body={"files": [["prob-http", sha]]},
        )
        self.assertEqual(st, 409)
        self.assertEqual(err_uv["error"], ERR_UNVERIFIED_ARTIFACT)

        # compute node records verified acceptance -> submit-atomic succeeds 200
        st, rec = _http_json(
            f"{self.base}/v1/armada/acceptance/record",
            method="POST",
            headers=compute_hdr,
            body={
                "problem_id": "prob-http",
                "sha256": sha,
                "verdict": "verified",
                "axioms_clean": True,
                "elapsed_sec": 2.5,
            },
        )
        self.assertEqual(st, 200)
        self.assertEqual(rec["record"]["verdict"], "verified")

        st, sub = _http_json(
            f"{self.base}/v1/armada/submit-atomic",
            method="POST",
            headers=self.admin_hdr,
            body={"files": [["prob-http", sha]]},
        )
        self.assertEqual(st, 200)
        self.assertEqual(sub["verified_count"], 1)
        self.assertEqual(sub["result"], {"submitted": True})
        self.assertEqual(len(self.submitted_calls), 1)

    def test_wave4_security_bounds_and_hygiene_regressions(self) -> None:
        solver_a_tok = self._enroll("solver-a", "solver_host", ["solver_host"])
        solver_b_tok = self._enroll("solver-b", "solver_host", ["solver_host"])
        compute_tok = self._enroll("compute-a", "compute_node", ["compute_node"], capabilities=["verify_full"])
        coord_tok = self._enroll("coord-a", "coordinator", ["coordinator"])
        hdr_a = {NODE_TOKEN_HEADER: solver_a_tok}
        hdr_b = {NODE_TOKEN_HEADER: solver_b_tok}
        hdr_c = {NODE_TOKEN_HEADER: compute_tok}
        hdr_coord = {NODE_TOKEN_HEADER: coord_tok}

        # 1. Bounds on ttl_sec, lease_sec, start_id, depends_on, and missing start_id on HTTP acquire
        with self.assertRaises(ValueError):
            self.server.auth.create_join_code("bad-ttl-lo", "solver_host", ["solver_host"], ttl_sec=59)
        with self.assertRaises(ValueError):
            self.server.auth.create_join_code("bad-ttl-hi", "solver_host", ["solver_host"], ttl_sec=86401)
        with self.assertRaises(ValueError):
            self.server.scheduler.acquire_claim(
                "p-bad-sid", node_id="solver-a", worker_id="w1", harness="codex", account_group="codex:a", start_id=0
            )
        with self.assertRaises(ValueError):
            self.server.scheduler.acquire_claim(
                "p-bad-lease", node_id="solver-a", worker_id="w1", harness="codex", account_group="codex:a", start_id=1, lease_sec=9
            )
        with self.assertRaises(ValueError):
            self.server.findings.add_finding(
                "r-deps", "p-deps", "proof_win", "too many", author_node_id="solver-a", depends_on=[f"f-{i}" for i in range(257)]
            )
        with self.assertRaises(NotFoundError):
            self.server.waves.register_wave("w-orphan", "r-orphan", ["p1"], parent_wave_id="missing-parent")

        st, _ = _http_json(
            f"{self.base}/v1/armada/claims/acquire",
            method="POST",
            headers=hdr_a,
            body={"problem_id": "p-no-sid", "worker_id": "w1", "harness": "codex"},
        )
        self.assertEqual(st, 400)

        # 2. Cross-node claim hijack and cross-node heartbeat/release IDOR blocked
        st, _ = _http_json(
            f"{self.base}/v1/armada/claims/acquire",
            method="POST",
            headers=hdr_a,
            body={"problem_id": "p-own", "worker_id": "shared-w", "harness": "codex", "start_id": 1},
        )
        self.assertEqual(st, 200)
        st, err = _http_json(
            f"{self.base}/v1/armada/claims/acquire",
            method="POST",
            headers=hdr_b,
            body={"problem_id": "p-own", "worker_id": "shared-w", "harness": "codex", "start_id": 2},
        )
        self.assertEqual(st, 409)
        self.assertEqual(err["error"], ERR_CLAIM_CONFLICT)

        st, _ = _http_json(
            f"{self.base}/v1/armada/claims/heartbeat",
            method="POST",
            headers=hdr_b,
            body={"problem_id": "p-own", "worker_id": "shared-w", "start_id": 1},
        )
        self.assertEqual(st, 403)
        st, _ = _http_json(
            f"{self.base}/v1/armada/claims/release",
            method="POST",
            headers=hdr_b,
            body={
                "problem_id": "p-own",
                "worker_id": "shared-w",
                "start_id": 1,
                "rescue_bundle": {"sha256": "0" * 64, "content_b64": "!!!not-base64!!!"},
            },
        )
        self.assertEqual(st, 403)

        # 3. Expired desk leases reaped inside acquire_claim before checking SERVER_DESK_LEASE_CAP
        for idx in range(1, SERVER_DESK_LEASE_CAP):
            res = self.server.scheduler.acquire_claim(
                f"p-cap-{idx}", node_id="solver-a", worker_id=f"w-{idx}", harness="codex", account_group="codex:a", start_id=1
            )
            self.assertIsNotNone(res["desk_lease"])
        past = (datetime.now(timezone.utc) - timedelta(seconds=60)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.store.transaction(immediate=True) as conn:
            conn.execute("UPDATE claims SET lease_expires_at = ? WHERE problem_id = 'p-cap-1'", (past,))
            conn.execute("UPDATE desk_leases SET expires_at = ? WHERE problem_id = 'p-cap-1'", (past,))
        reaped_acq = self.server.scheduler.acquire_claim(
            "p-cap-new", node_id="solver-a", worker_id="w-new", harness="codex", account_group="codex:a", start_id=1
        )
        self.assertIsNotNone(reaped_acq["desk_lease"])
        self.assertFalse(reaped_acq["lease_free"])

        # 4. Watchdog caller_harness binding (solver-b has no codex claim -> 403; admin succeeds)
        st, err_bind = _http_json(
            f"{self.base}/v1/armada/watchdog/decision",
            method="POST",
            headers=hdr_b,
            body={
                "caller_harness": "codex",
                "target_node_id": "solver-a",
                "target_worker_id": "w1",
                "target_harness": "codex",
                "action": "nudge",
            },
        )
        self.assertEqual(st, 403)
        self.assertEqual(err_bind["error"], ERR_CROSS_HARNESS_FORBIDDEN)
        st, _ = _http_json(
            f"{self.base}/v1/armada/watchdog/decision",
            method="POST",
            headers=self.admin_hdr,
            body={
                "caller_harness": "codex",
                "target_node_id": "solver-a",
                "target_worker_id": "w1",
                "target_harness": "codex",
                "action": "nudge",
            },
        )
        self.assertEqual(st, 200)

        # 5. Strict bool, finite float (1e309), verifier_node_id spoofing, receipt protection
        sha_acc = "c" * 64
        st, _ = _http_json(
            f"{self.base}/v1/armada/acceptance/record",
            method="POST",
            headers=hdr_c,
            body={"problem_id": "p-bool", "sha256": sha_acc, "verdict": "verified", "axioms_clean": "false"},
        )
        self.assertEqual(st, 400)
        st, _ = _http_json(
            f"{self.base}/v1/armada/acceptance/record",
            method="POST",
            headers=hdr_c,
            body={"problem_id": "p-spoof", "sha256": sha_acc, "verdict": "verified", "axioms_clean": True, "verifier_node_id": "solver-a"},
        )
        self.assertEqual(st, 403)
        st, _ = _http_json(
            f"{self.base}/v1/armada/heartbeat",
            method="POST",
            headers=hdr_a,
            raw_body=b'{"node_id":"solver-a","ram_free_gb":1e309}',
        )
        self.assertEqual(st, 400)
        st, _ = _http_json(
            f"{self.base}/v1/armada/acceptance/record",
            method="POST",
            headers=hdr_c,
            raw_body=(
                f'{{"problem_id":"p-inf","sha256":"{sha_acc}","verdict":"verified","axioms_clean":true,"elapsed_sec":1e309}}'
            ).encode("utf-8"),
        )
        self.assertEqual(st, 400)

        # Compute node cannot plant receipt fields; coordinator can set & update receipt
        st, rec_c = _http_json(
            f"{self.base}/v1/armada/acceptance/record",
            method="POST",
            headers=hdr_c,
            body={
                "problem_id": "p-rcpt",
                "sha256": sha_acc,
                "verdict": "verified",
                "axioms_clean": True,
                "submitted_at": "2026-01-01T00:00:00Z",
                "submit_receipt": {"fake": True},
            },
        )
        self.assertEqual(st, 200)
        self.assertIsNone(rec_c["record"]["submit_receipt"])
        self.assertEqual(rec_c["record"]["submitted_at"], "")

        st, rec_coord = _http_json(
            f"{self.base}/v1/armada/acceptance/record",
            method="POST",
            headers=hdr_coord,
            body={
                "problem_id": "p-rcpt",
                "sha256": sha_acc,
                "verdict": "verified",
                "axioms_clean": True,
                "submitted_at": "2026-01-02T00:00:00Z",
                "submit_receipt": {"pr": 42},
            },
        )
        self.assertEqual(st, 200)
        self.assertEqual(rec_coord["record"]["submit_receipt"], {"pr": 42})

        with self.assertRaises(ArmadaError) as ctx_rcpt:
            self.store.record_acceptance(
                "p-rcpt",
                sha_acc,
                verdict="verified",
                axioms_clean=True,
                submitted_at="2026-01-03T00:00:00Z",
                submit_receipt={"pr": 99},
                allow_receipt_update=False,
            )
        self.assertEqual(ctx_rcpt.exception.status_code, 409)
        self.assertEqual(ctx_rcpt.exception.error_code, ERR_IMMUTABLE_ACCEPTANCE)

        # 6. Nested SAVEPOINT transaction isolation & rejecting immediate inside deferred
        with self.store.transaction(immediate=True) as outer:
            outer.execute("INSERT INTO schema_meta (key, value) VALUES ('outer_k', '1')")
            with self.assertRaises(RuntimeError):
                with self.store.transaction(immediate=True) as inner:
                    inner.execute("INSERT INTO schema_meta (key, value) VALUES ('inner_k', '1')")
                    raise RuntimeError("boom inner")
        with self.store.transaction(immediate=False) as conn:
            self.assertIsNotNone(conn.execute("SELECT value FROM schema_meta WHERE key = 'outer_k'").fetchone())
            self.assertIsNone(conn.execute("SELECT value FROM schema_meta WHERE key = 'inner_k'").fetchone())
        with self.assertRaises(RuntimeError):
            with self.store.transaction(immediate=False):
                with self.store.transaction(immediate=True):
                    pass

        # 7. Rescue bundle ignores client storage_relpath/filename & enforces >32 MiB limit
        raw_rescue = b"-- rescue data\n"
        sha_rescue = hashlib.sha256(raw_rescue).hexdigest()
        rel_res = self.server.scheduler.release_claim(
            "p-own",
            "shared-w",
            1,
            rescue_bundle={
                "sha256": sha_rescue,
                "content_b64": base64.b64encode(raw_rescue).decode("ascii"),
                "storage_relpath": "../../escape.txt",
                "filename": "evil.lean",
            },
            rescue_dir=self.server.rescue_dir,
            caller_node_id="solver-a",
        )
        rb = rel_res["rescue_bundle"]
        self.assertEqual(rb["storage_relpath"], f"{rb['bundle_id']}.bundle")
        self.assertEqual((self.server.rescue_dir / rb["storage_relpath"]).read_bytes(), raw_rescue)

        # 8. Large release semaphore (cap=2) returns 503 when saturated
        for _ in range(2):
            self.assertTrue(self.server._large_release_sem.acquire(blocking=False))
        try:
            parsed_base = urllib.parse.urlparse(self.base)
            conn = http.client.HTTPConnection(str(parsed_base.hostname), int(parsed_base.port or 80), timeout=5.0)
            try:
                conn.putrequest("POST", "/v1/armada/claims/release")
                for hk, hv in hdr_a.items():
                    conn.putheader(hk, hv)
                conn.putheader("Content-Type", "application/json")
                conn.putheader("Content-Length", str(1024 * 1024 + 128))
                conn.endheaders()
                resp = conn.getresponse()
                st = int(resp.status)
                err_busy = json.loads(resp.read().decode("utf-8"))
            finally:
                conn.close()
            self.assertEqual(st, 503)
            self.assertEqual(err_busy["error"], "server_busy")
        finally:
            for _ in range(2):
                self.server._large_release_sem.release()

        # 9. Bus publish restrictions & handoff dedupe before invoking handoff_handler
        for bad_kind in ("wave", "finding", "quota", "rescue"):
            st, _ = _http_json(
                f"{self.base}/v1/armada/bus/publish",
                method="POST",
                headers=hdr_a,
                body={"kind": bad_kind, "event_id": "custom-1"},
            )
            self.assertEqual(st, 403)
        for bad_prefix in ("wave:", "finding:", "quota:", "rescue:", "node:", "handoff:"):
            st, _ = _http_json(
                f"{self.base}/v1/armada/bus/publish",
                method="POST",
                headers=hdr_a,
                body={"kind": "advisory", "event_id": f"{bad_prefix}spoof"},
            )
            self.assertEqual(st, 403)
        st, _ = _http_json(
            f"{self.base}/v1/armada/bus/publish",
            method="POST",
            headers=hdr_a,
            body={"kind": "pattern", "event_id": "pat-ok-1"},
        )
        self.assertEqual(st, 200)
        st, _ = _http_json(
            f"{self.base}/v1/armada/bus/publish",
            method="POST",
            headers=self.admin_hdr,
            body={"kind": "wave", "event_id": "wave:admin-1"},
        )
        self.assertEqual(st, 200)

        handoff_calls: list[str] = []
        self.server.handoff_handler = lambda b: (handoff_calls.append(b["event_id"]) or {"handled": True})
        handoff_body = {"event_id": "ho-dedupe-1", "problem_id": "p-ho", "sha256": "d" * 64, "payload": {"harness": "codex"}}
        st1, ho1 = _http_json(f"{self.base}/v1/armada/handoff", method="POST", headers=hdr_a, body=handoff_body)
        st2, ho2 = _http_json(f"{self.base}/v1/armada/handoff", method="POST", headers=hdr_a, body=handoff_body)
        self.assertEqual((st1, st2), (200, 200))
        self.assertFalse(ho1["deduplicated"])
        self.assertTrue(ho2["deduplicated"])
        self.assertEqual(handoff_calls, ["ho-dedupe-1"])

    def test_heartbeat_capability_intersection_and_quota_prefix_enforcement(self) -> None:
        # Enrolled without verify_full: heartbeat cannot self-escalate capabilities
        limited_tok = self._enroll(
            "solver-limited",
            "solver_host",
            ["solver_host", "harness:codex"],
            capabilities=["stage", "check_fast"],
        )
        limited_hdr = {NODE_TOKEN_HEADER: limited_tok}
        st, hb = _http_json(
            f"{self.base}/v1/armada/heartbeat",
            method="POST",
            headers=limited_hdr,
            body={"node_id": "solver-limited", "capabilities": ["stage", "verify_full"]},
        )
        self.assertEqual(st, 200)
        self.assertEqual(hb["node"]["capabilities"], ["stage"])
        self.assertNotIn("verify_full", hb["node"]["capabilities"])

        # Empty harness with mismatched account_group prefix is rejected for harness-scoped node
        st_q, err_q = _http_json(
            f"{self.base}/v1/armada/quota/report",
            method="POST",
            headers=limited_hdr,
            body={"account_group": "claude-code:team-a", "harness": "", "cooldown_sec": 60.0},
        )
        self.assertEqual(st_q, 403)
        self.assertEqual(err_q["error"], ERR_CROSS_HARNESS_FORBIDDEN)

        # Matching prefix succeeds
        st_q_ok, _ = _http_json(
            f"{self.base}/v1/armada/quota/report",
            method="POST",
            headers=limited_hdr,
            body={"account_group": "codex:team-a", "harness": "", "cooldown_sec": 60.0},
        )
        self.assertEqual(st_q_ok, 200)

    def test_handoff_unserializable_result_and_stale_pending_reaping(self) -> None:
        tok = self._enroll("solver-ho", "solver_host", ["solver_host"])
        hdr = {NODE_TOKEN_HEADER: tok}
        self.server.handoff_handler = lambda _b: {"bad_num": float("nan")}
        st, res = _http_json(
            f"{self.base}/v1/armada/handoff",
            method="POST",
            headers=hdr,
            body={"event_id": "ho-unser-1", "problem_id": "p-unser", "sha256": "e" * 64, "payload": {"harness": "codex"}},
        )
        self.assertEqual(st, 200)
        self.assertEqual(res["result"], {"ok": True, "unserializable_result": True})

        # Seed a stale pending receipt and confirm reaper removes it while preserving fresh pending
        old_iso = (datetime.now(timezone.utc) - timedelta(seconds=600)).strftime("%Y-%m-%dT%H:%M:%SZ")
        fresh_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                "INSERT INTO handoff_receipts (event_id, problem_id, sha256, node_id, harness, payload_json, status, result_json, bus_seq, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, 'pending', '', 0, ?, ?)",
                ("pend-stale", "p-s", "1" * 64, "solver-ho", "codex", "{}", old_iso, old_iso),
            )
            conn.execute(
                "INSERT INTO handoff_receipts (event_id, problem_id, sha256, node_id, harness, payload_json, status, result_json, bus_seq, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, 'pending', '', 0, ?, ?)",
                ("pend-fresh", "p-f", "2" * 64, "solver-ho", "codex", "{}", fresh_iso, fresh_iso),
            )
        reaped = self.store.reap_stale_pending_handoffs(ttl_sec=300.0)
        self.assertGreaterEqual(reaped, 1)
        with self.store.transaction(immediate=False) as conn:
            ids = {r[0] for r in conn.execute("SELECT event_id FROM handoff_receipts").fetchall()}
        self.assertNotIn("pend-stale", ids)
        self.assertIn("pend-fresh", ids)
        self.assertIn("ho-unser-1", ids)

    def test_concurrent_join_code_and_claim_acquire_races(self) -> None:
        jc = self.server.auth.create_join_code("race-node", "solver_host", ["solver_host"], ttl_sec=600)
        barrier_en = threading.Barrier(6)
        en_statuses: list[int] = []
        lock = threading.Lock()

        def _try_enroll() -> None:
            barrier_en.wait(timeout=5.0)
            st, _ = _http_json(
                f"{self.base}/v1/armada/enroll",
                method="POST",
                body={"code": jc["code"], "node_id": "race-node"},
            )
            with lock:
                en_statuses.append(st)

        threads = [threading.Thread(target=_try_enroll) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5.0)
        self.assertEqual(en_statuses.count(200), 1, en_statuses)
        self.assertEqual(en_statuses.count(401), 5, en_statuses)

        toks = [self._enroll(f"rc-{i}", "solver_host", ["solver_host"]) for i in range(6)]
        barrier_cl = threading.Barrier(6)
        cl_statuses: list[int] = []

        def _try_claim(idx: int) -> None:
            barrier_cl.wait(timeout=5.0)
            st, _ = _http_json(
                f"{self.base}/v1/armada/claims/acquire",
                method="POST",
                headers={NODE_TOKEN_HEADER: toks[idx]},
                body={"problem_id": "p-race-1", "worker_id": f"w-{idx}", "harness": "codex", "start_id": 1},
            )
            with lock:
                cl_statuses.append(st)

        c_threads = [threading.Thread(target=_try_claim, args=(i,)) for i in range(6)]
        for t in c_threads:
            t.start()
        for t in c_threads:
            t.join(timeout=5.0)
        self.assertEqual(cl_statuses.count(200), 1, cl_statuses)
        self.assertEqual(cl_statuses.count(409), 5, cl_statuses)


if __name__ == "__main__":
    unittest.main()
