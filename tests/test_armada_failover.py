"""Offline tests for ProviderPoolManager, WatchdogEngine, ArmadaBus, and ArmadaClient failover."""
from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from lts_fleet.armada.armada_bus import ArmadaBus
from lts_fleet.armada.auth import ArmadaAuthManager
from lts_fleet.armada.client import ArmadaClient
from lts_fleet.armada.contracts import (
    ERR_CROSS_HARNESS_FORBIDDEN,
    ERR_STALE_START_ID,
    CoordinatorUnavailableError,
    CrossHarnessForbiddenError,
)
from lts_fleet.armada.provider_pool import ProviderPoolManager
from lts_fleet.armada.server import ArmadaCoordinatorServer
from lts_fleet.armada.store import ArmadaStore
from lts_fleet.armada.watchdog_engine import WatchdogEngine
from lts_fleet.config import REDACTED_SENTINEL


class TestProviderPoolManager(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.store = ArmadaStore(Path(self._td.name) / "armada.db")
        self.addCleanup(self.store.close)
        self.pool = ProviderPoolManager(self.store)

    def test_account_group_isolation_tier_shift_and_auto_expiry(self) -> None:
        pools = [
            {"name": "codex-a", "harness": "codex", "account_group": "codex:acct-a", "tier": "rescue_only"},
            {"name": "codex-b", "harness": "codex", "account_group": "codex:acct-b", "tier": "any"},
            {"name": "claude-main", "harness": "claude-code", "account_group": "claude-code:default", "tier": "any"},
        ]

        # Initially nothing cooling down
        self.assertEqual(
            self.pool.compute_shifted_tiers(pools),
            {"codex-a": [], "codex-b": [], "claude-main": []},
        )

        # Cooling down codex:acct-a must NOT cool down codex:acct-b
        self.pool.report_quota_cooldown(
            "codex:acct-a",
            "codex",
            300,
            reason="429 rate limit",
            reported_by_node_id="node-1",
        )
        self.assertTrue(self.pool.is_group_cooling_down("codex:acct-a"))
        self.assertFalse(self.pool.is_group_cooling_down("codex:acct-b"))

        shifted = self.pool.compute_shifted_tiers(pools)
        self.assertEqual(shifted["codex-a"], [])
        self.assertEqual(shifted["codex-b"], ["P0_own_partial", "deep_and_rescue"])
        self.assertEqual(shifted["claude-main"], ["P0_own_partial", "deep_and_rescue"])

        # Backdate cooldown_until to verify automatic expiration
        past = (datetime.now(timezone.utc) - timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                "UPDATE quota_groups SET cooldown_until = ? WHERE account_group = 'codex:acct-a'",
                (past,),
            )
        self.assertFalse(self.pool.is_group_cooling_down("codex:acct-a"))
        groups = {g["account_group"]: g for g in self.pool.list_quota_groups(expire_elapsed=True)}
        self.assertEqual(groups["codex:acct-a"]["state"], "active")
        self.assertEqual(self.pool.compute_shifted_tiers(pools)["codex-b"], [])

        # Explicit clear also sets state=active
        self.pool.report_quota_cooldown("codex:acct-b", "codex", 600, reason="manual")
        self.assertTrue(self.pool.is_group_cooling_down("codex:acct-b"))
        cleared = self.pool.clear_quota_cooldown("codex:acct-b")
        self.assertEqual(cleared["state"], "active")
        self.assertFalse(self.pool.is_group_cooling_down("codex:acct-b"))

        # Bounds enforced: cooldown_sec in [1, 7*86400]
        with self.assertRaises(ValueError):
            self.pool.report_quota_cooldown("codex:acct-b", "codex", 0.5, reason="too short")
        with self.assertRaises(ValueError):
            self.pool.report_quota_cooldown("codex:acct-b", "codex", 7 * 86400 + 1, reason="too long")


class TestWatchdogEngine(unittest.TestCase):
    def test_persistence_across_reopen_and_cross_harness_forbidden(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "armada.db"
            with ArmadaStore(db_path) as store1:
                wd1 = WatchdogEngine(store1)
                rec1 = wd1.record_decision(
                    "codex",
                    target_node_id="node-1",
                    target_worker_id="w1",
                    target_harness="codex",
                    action="nudge",
                    stall_score=0.8,
                    decision={"reason": "idle"},
                    backoff_sec=30,
                )
                self.assertEqual(rec1["consecutive_nudges"], 1)
                self.assertTrue(rec1["backoff_until"])

                # Pre-DB check: caller_harness != target_harness -> 403
                with self.assertRaises(CrossHarnessForbiddenError) as ctx_pre:
                    wd1.record_decision(
                        "claude-code",
                        target_node_id="node-1",
                        target_worker_id="w2",
                        target_harness="codex",
                        action="pause",
                    )
                self.assertEqual(ctx_pre.exception.status_code, 403)
                self.assertEqual(ctx_pre.exception.error_code, ERR_CROSS_HARNESS_FORBIDDEN)
                self.assertIsNone(wd1.get_state("node-1", "w2"))

            # Reopen SQLite DB and verify persistence + stored-row cross-harness enforcement
            with ArmadaStore(db_path) as store2:
                wd2 = WatchdogEngine(store2)
                loaded = wd2.get_state("node-1", "w1")
                assert loaded is not None
                self.assertEqual(loaded["consecutive_nudges"], 1)
                self.assertEqual(loaded["last_decision"], {"reason": "idle"})

                # Stored-row check: caller & target both say claude-code, but DB row is codex -> 403
                with self.assertRaises(CrossHarnessForbiddenError) as ctx_row:
                    wd2.record_decision(
                        "claude-code",
                        target_node_id="node-1",
                        target_worker_id="w1",
                        target_harness="claude-code",
                        action="recycle",
                    )
                self.assertEqual(ctx_row.exception.status_code, 403)
                self.assertEqual(ctx_row.exception.error_code, ERR_CROSS_HARNESS_FORBIDDEN)

                # Same-harness nudge increments, healthy resets to 0
                rec2 = wd2.record_decision(
                    "codex",
                    target_node_id="node-1",
                    target_worker_id="w1",
                    target_harness="codex",
                    action="warn",
                    stall_score=0.9,
                )
                self.assertEqual(rec2["consecutive_nudges"], 2)
                rec3 = wd2.record_decision(
                    "codex",
                    target_node_id="node-1",
                    target_worker_id="w1",
                    target_harness="codex",
                    action="healthy",
                    stall_score=0.0,
                )
                self.assertEqual(rec3["consecutive_nudges"], 0)
                self.assertEqual(rec3["backoff_until"], "")
                self.assertEqual(len(wd2.list_states(harness="codex")), 1)
                self.assertEqual(wd2.list_states(harness="claude-code"), [])

                # Bounds enforced: backoff_sec <= 86400
                with self.assertRaises(ValueError):
                    wd2.record_decision(
                        "codex",
                        target_node_id="node-1",
                        target_worker_id="w1",
                        target_harness="codex",
                        action="nudge",
                        backoff_sec=86401,
                    )


class TestArmadaBus(unittest.TestCase):
    def test_idempotency_sync_since_and_mirror_to_jsonl(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with ArmadaStore(Path(td) / "armada.db") as store:
                bus = ArmadaBus(store)

                ev1 = bus.publish("advisory", event_id="ev-fixed", harness="codex", problem_id="p1", payload={"n": 1})
                ev1_dup = bus.publish("advisory", event_id="ev-fixed", harness="codex", problem_id="p1", payload={"n": 2})
                ev2 = bus.publish("skip", event_id="ev-2", harness="claude-code", problem_id="p2", payload={"why": "dup"})
                self.assertEqual(ev1["seq"], ev1_dup["seq"])
                self.assertEqual(ev1_dup["payload"], {"n": 1})
                self.assertGreater(ev2["seq"], ev1["seq"])

                with self.assertRaises(ValueError):
                    bus.publish("not_a_kind")

                synced = bus.sync_since(since_seq=ev1["seq"])
                self.assertEqual([e["event_id"] for e in synced["events"]], ["ev-2"])
                self.assertEqual(synced["latest_seq"], ev2["seq"])
                self.assertIsInstance(synced["quota_groups"], list)

                jsonl = Path(td) / "mirror" / "bus.jsonl"
                count1 = bus.mirror_to_jsonl(jsonl, since_seq=0)
                self.assertEqual(count1, 2)
                count2 = bus.mirror_to_jsonl(jsonl, since_seq=ev1["seq"])
                self.assertEqual(count2, 1)
                lines = [json.loads(line) for line in jsonl.read_text(encoding="utf-8").splitlines()]
                self.assertEqual([row["event_id"] for row in lines], ["ev-fixed", "ev-2", "ev-2"])


class TestArmadaClientFailover(unittest.TestCase):
    def test_url_ssrf_https_validation_and_token_redaction(self) -> None:
        # Reject plaintext non-loopback HTTP, metadata/link-local, bad scheme, control chars
        for bad_url in (
            "http://203.0.113.10:8795",
            "http://169.254.169.254:8795",
            "http://metadata.google.internal:8795",
            "https://169.254.169.254/latest",
            "ftp://127.0.0.1:8795",
            "http://127.0.0.1:8795\r\nX: y",
        ):
            with self.assertRaises(ValueError, msg=bad_url):
                ArmadaClient(bad_url, node_id="node-1", allow_insecure_http=bad_url.startswith("http://169") or "metadata" in bad_url)

        # Valid URLs
        ArmadaClient("https://coord.example.com:8795", node_id="node-1")
        ArmadaClient("http://127.0.0.1:8795", node_id="node-1")
        ArmadaClient("http://203.0.113.5:8795", node_id="node-1", allow_insecure_http=True)

        # Token redaction in repr and errors
        secret = "super-secret-node-token-xyz"

        def _failing_transport(method: str, path: str, payload: Any, headers: dict[str, str]) -> tuple[int, dict[str, Any]]:
            raise CoordinatorUnavailableError(f"boom with token {secret}")

        client = ArmadaClient(
            "http://127.0.0.1:8795",
            node_id="node-1",
            token=secret,
            transport=_failing_transport,
        )
        self.assertNotIn(secret, repr(client))
        with self.assertRaises(CoordinatorUnavailableError) as ctx:
            client.topology()
        self.assertNotIn(secret, ctx.exception.message)
        self.assertIn(REDACTED_SENTINEL, ctx.exception.message)

    def test_state_machine_fail_closed_spool_and_idempotent_replay(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            spool_dir = Path(td) / "spool"
            now = [100.0]
            observed_states: list[str] = []
            calls: list[tuple[str, str, dict[str, Any] | None]] = []
            mode = ["down"]

            def _transport(method: str, path: str, payload: dict[str, Any] | None, headers: dict[str, str]) -> tuple[int, dict[str, Any]]:
                calls.append((method, path, payload))
                if mode[0] == "down":
                    raise CoordinatorUnavailableError("coordinator unreachable")
                if path == "/v1/armada/handoff":
                    return 200, {"ok": True}
                if path == "/v1/armada/claims/release":
                    # Simulate idempotent replay encountering stale_start_id
                    return 409, {"ok": False, "error": ERR_STALE_START_ID, "message": "already released"}
                if path.startswith("/v1/armada/sync"):
                    observed_states.append(client.failover_state)
                    return 200, {"ok": True, "events": [], "quota_groups": [], "latest_seq": 7}
                return 200, {"ok": True}

            client = ArmadaClient(
                "http://127.0.0.1:8795",
                node_id="solver-1",
                token="tok-12345",
                spool_dir=spool_dir,
                grace_disconnect_sec=60.0,
                time_fn=lambda: now[0],
                transport=_transport,
            )
            self.assertEqual(client.failover_state, "CONNECTED")

            # First failure within grace -> DEGRADED_GRACE
            with self.assertRaises(CoordinatorUnavailableError):
                client.topology()
            self.assertEqual(client.failover_state, "DEGRADED_GRACE")

            # Advance past grace_disconnect_sec -> OFFLINE_DRAINING
            now[0] = 161.0
            self.assertEqual(client.failover_state, "OFFLINE_DRAINING")

            # New claim acquisition fails closed 503 without calling transport
            calls_before = len(calls)
            with self.assertRaises(CoordinatorUnavailableError) as ctx_503:
                client.acquire_claim("prob-1", worker_id="w1", harness="codex", start_id=1)
            self.assertEqual(ctx_503.exception.status_code, 503)
            self.assertEqual(len(calls), calls_before)

            # Spool handoff and release locally
            sha = "a" * 64
            client.spool_handoff("prob-1", sha, {"harness": "codex", "summary": "done"})
            client.spool_release("prob-1", "w1", 1, outcome="released")
            self.assertEqual(client.pending_spool_count(), 2)

            # Bring coordinator back up -> RECONNECTING during flush_spool -> CONNECTED after sync
            mode[0] = "up"
            res = client.flush_spool(since_seq=0)
            self.assertEqual(observed_states, ["RECONNECTING"])
            self.assertEqual(res["flushed"], 1)
            self.assertEqual(res["deduped"], 1)
            self.assertEqual(res["remaining"], 0)
            self.assertEqual(res["errors"], [])
            self.assertEqual(res["failover_state"], "CONNECTED")
            self.assertEqual(client.failover_state, "CONNECTED")
            self.assertEqual(client.pending_spool_count(), 0)

    def test_live_loopback_spool_replay_idempotency(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with ArmadaStore(Path(td) / "armada.db") as store:
                server = ArmadaCoordinatorServer(store, host="127.0.0.1", port=0, admin_token="adm-tok")
                server.start()
                try:
                    auth = ArmadaAuthManager(store)
                    jc = auth.create_join_code("node-live", "solver_host", ["solver_host"])
                    client = ArmadaClient(
                        server.base_url,
                        node_id="node-live",
                        spool_dir=Path(td) / "spool",
                        grace_disconnect_sec=10.0,
                    )
                    en = client.enroll(jc["code"], capabilities=["stage"])
                    self.assertTrue(en["token"])

                    acq = client.acquire_claim("prob-live", worker_id="w1", harness="codex", start_id=2)
                    self.assertTrue(acq["ok"])

                    sha = "b" * 64
                    client.spool_handoff("prob-live", sha, {"harness": "codex"})
                    client.spool_release("prob-live", "w1", 2, outcome="handoff")
                    self.assertEqual(client.pending_spool_count(), 2)

                    flush = client.flush_spool(since_seq=0)
                    self.assertEqual(flush["flushed"], 2)
                    self.assertEqual(flush["remaining"], 0)
                    self.assertEqual(flush["errors"], [])
                    self.assertEqual(flush["failover_state"], "CONNECTED")
                    self.assertTrue(any(e["problem_id"] == "prob-live" for e in flush["sync"]["events"]))
                finally:
                    server.shutdown()

    def test_wave4_grace_zero_spool_isolation_and_long_filename(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            spool_dir = Path(td) / "spool"
            now = [50.0]
            mode = ["down"]

            def _transport(method: str, path: str, payload: dict[str, Any] | None, headers: dict[str, str]) -> tuple[int, dict[str, Any]]:
                if mode[0] == "down":
                    raise CoordinatorUnavailableError("down")
                if path.startswith("/v1/armada/sync"):
                    return 200, {"ok": True, "events": [], "quota_groups": [], "latest_seq": 1}
                return 200, {"ok": True}

            client = ArmadaClient(
                "http://127.0.0.1:8795",
                node_id="solver-1",
                spool_dir=spool_dir,
                grace_disconnect_sec=0.0,
                time_fn=lambda: now[0],
                transport=_transport,
            )
            # grace_disconnect_sec=0.0 transitions immediately to OFFLINE_DRAINING
            with self.assertRaises(CoordinatorUnavailableError):
                client.topology()
            self.assertEqual(client.failover_state, "OFFLINE_DRAINING")

            # Long problem_id spool filename is truncated/hashed to <= 140 bytes
            long_pid = "p" * 195
            long_path = client.spool_handoff(long_pid, "a" * 64, {"harness": "codex"})
            self.assertLessEqual(len(long_path.name.encode("utf-8")), 140)

            # Successful RPC must NOT reset failover_state to CONNECTED while spool is non-empty
            mode[0] = "up"
            client.topology()
            self.assertNotEqual(client.failover_state, "CONNECTED")

            # Corrupt release entry (non-integer start_id) must not block draining valid entries
            bad_path = spool_dir / "00000000000000000001_000001_release_bad.json"
            bad_path.write_text(json.dumps({"kind": "release", "problem_id": "p-bad", "start_id": "bad"}), encoding="utf-8")
            bad_null = spool_dir / "00000000000000000002_000002_release_null.json"
            bad_null.write_text(json.dumps({"kind": "release", "problem_id": "p-null", "start_id": None}), encoding="utf-8")

            res = client.flush_spool(since_seq=0)
            self.assertEqual(res["flushed"], 1)
            self.assertEqual(res["remaining"], 0)
            self.assertEqual(res["quarantined"], 2)
            self.assertEqual(len(res["errors"]), 2)
            self.assertFalse(long_path.exists())
            self.assertFalse(bad_path.exists())
            self.assertFalse(bad_null.exists())
            quarantine_dir = spool_dir / "quarantine"
            self.assertTrue((quarantine_dir / bad_path.name).exists())
            self.assertTrue((quarantine_dir / bad_null.name).exists())

    def test_auto_spool_handoff_preserves_event_id_across_flush(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            spool_dir = Path(td) / "spool"
            is_up = [False]
            received_bodies: list[dict[str, Any]] = []

            def _transport(method: str, url: str, payload: dict[str, Any] | None, _headers: dict[str, str]) -> tuple[int, dict[str, Any]]:
                if not is_up[0]:
                    raise OSError("coordinator unreachable")
                if url.endswith("/v1/armada/handoff") and method == "POST":
                    parsed = dict(payload or {})
                    received_bodies.append(parsed)
                    return 200, {"ok": True, "event_id": parsed.get("event_id")}
                if "/v1/armada/sync" in url:
                    return 200, {"ok": True, "events": [], "quota_groups": [], "latest_seq": 1}
                return 200, {"ok": True}

            client = ArmadaClient(
                "http://127.0.0.1:8796",
                node_id="solver-1",
                spool_dir=spool_dir,
                grace_disconnect_sec=0.0,
                transport=_transport,
            )
            sp = client.handoff(
                "p-auto-ev",
                "f" * 64,
                {"harness": "codex"},
                event_id="evt-stable-42",
                auto_spool=True,
            )
            self.assertTrue(sp["spooled"])
            self.assertEqual(sp["event_id"], "evt-stable-42")
            spooled_json = json.loads(Path(sp["spool_path"]).read_text(encoding="utf-8"))
            self.assertEqual(spooled_json["event_id"], "evt-stable-42")

            is_up[0] = True
            flushed = client.flush_spool(since_seq=0)
            self.assertEqual(flushed["flushed"], 1)
            self.assertEqual(flushed["remaining"], 0)
            self.assertEqual(len(received_bodies), 1)
            self.assertEqual(received_bodies[0]["event_id"], "evt-stable-42")


if __name__ == "__main__":
    unittest.main()
