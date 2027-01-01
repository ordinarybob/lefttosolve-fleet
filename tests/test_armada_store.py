"""Unit tests for Armada v0.5.0 Wave 0 contracts, SQLite WAL store, and backward-compatible config."""
from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path

from lts_fleet.armada import (
    ARMADA_DOMAIN_TABLES,
    ARMADA_PROTOCOL_VERSION,
    ERR_CROSS_HARNESS_FORBIDDEN,
    ERR_IMMUTABLE_ACCEPTANCE,
    SCHEMA_VERSION,
    ArmadaError,
    ArmadaStore,
    CrossHarnessForbiddenError,
)
from lts_fleet.armada.contracts import validate_account_group, validate_node_id, validate_sha256
from lts_fleet.config import (
    CONFIG_SCHEMA_VERSION,
    DEFAULT_CONFIG,
    SENSITIVE_SUBPROCESS_ENV_KEYS,
    FleetConfig,
    effective_pool_account_group,
    is_non_claim_lock_name,
    redact_text_secrets,
    validate_config_data,
)


class TestArmadaStoreAndContracts(unittest.TestCase):
    def test_wal_schema_and_reopen_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "claims" / "armada.db"
            with ArmadaStore(db_path) as store:
                with store.transaction(immediate=False) as conn:
                    jm = conn.execute("PRAGMA journal_mode").fetchone()[0]
                    fk = conn.execute("PRAGMA foreign_keys").fetchone()[0]
                self.assertEqual(str(jm).lower(), "wal")
                self.assertEqual(int(fk), 1)
                self.assertEqual(store.get_schema_version(), SCHEMA_VERSION)
                tables = set(store.list_tables())
                self.assertTrue(set(ARMADA_DOMAIN_TABLES).issubset(tables))
                self.assertEqual(len(ARMADA_DOMAIN_TABLES), 13)
                self.assertIn("schema_meta", tables)

            # Reopening existing DB must be idempotent
            with ArmadaStore(db_path) as store2:
                self.assertEqual(store2.get_schema_version(), SCHEMA_VERSION)
                self.assertTrue(set(ARMADA_DOMAIN_TABLES).issubset(set(store2.list_tables())))

    def test_node_upsert_and_olean_cache(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with ArmadaStore(Path(td) / "armada.db") as store:
                node = store.upsert_node(
                    "Node-A",
                    role="compute_node",
                    token_hash="a" * 64,
                    scopes=["compute_node"],
                    capabilities=["compile", "verify_full"],
                    ram_total_gb=64.0,
                    ram_free_gb=48.0,
                    cpu_cores=16,
                    slots_total=8,
                    slots_active=1,
                    toolchain_sha256="b" * 64,
                )
                self.assertEqual(node["node_id"], "node-a")
                self.assertEqual(store.get_node("node-a", include_secrets=True)["token_hash"], "a" * 64)
                # Empty token_hash on update preserves existing hash
                store.upsert_node(
                    "node-a",
                    role="compute_node",
                    token_hash="",
                    scopes=["compute_node"],
                    capabilities=["compile", "verify_full"],
                    ram_total_gb=64.0,
                    ram_free_gb=32.0,
                )
                self.assertEqual(store.get_node("node-a", include_secrets=True)["token_hash"], "a" * 64)
                self.assertEqual(store.get_node("node-a")["ram_free_gb"], 32.0)

                store.record_olean_cache(
                    "node-a",
                    "root-1:tc1",
                    toolchain_sha256="b" * 64,
                    root_id="root-1",
                    size_bytes=1024,
                )
                self.assertEqual(store.warm_nodes_for_root("root-1", "b" * 64), {"node-a"})
                self.assertEqual(store.warm_nodes_for_root("root-1", "c" * 64), set())

    def test_bus_event_idempotency_and_seq_order(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with ArmadaStore(Path(td) / "armada.db") as store:
                with store.transaction(immediate=True) as conn:
                    seq1 = store.insert_bus_event(
                        conn,
                        event_id="evt-1",
                        kind="advisory",
                        harness="codex",
                        problem_id="p1",
                        payload={"msg": "first"},
                    )
                    seq1_dup = store.insert_bus_event(
                        conn,
                        event_id="evt-1",
                        kind="advisory",
                        harness="codex",
                        problem_id="p1",
                        payload={"msg": "duplicate"},
                    )
                    seq2 = store.insert_bus_event(
                        conn,
                        event_id="evt-2",
                        kind="skip",
                        harness="claude-code",
                        problem_id="p2",
                        payload={"reason": "dead"},
                    )
                self.assertEqual(seq1, seq1_dup)
                self.assertGreater(seq2, seq1)
                events = store.query_bus_events(since_seq=0)
                self.assertEqual(len(events), 2)
                self.assertEqual(events[0]["payload"]["msg"], "first")
                self.assertEqual(store.query_bus_events(since_seq=seq1)[0]["event_id"], "evt-2")

    def test_acceptance_store_immutability(self) -> None:
        sha = "1" * 64
        with tempfile.TemporaryDirectory() as td:
            with ArmadaStore(Path(td) / "armada.db") as store:
                rec = store.record_acceptance(
                    "prob-1",
                    sha,
                    verdict="verified",
                    axioms_clean=True,
                    verifier_node_id="node-a",
                    elapsed_sec=12.5,
                )
                self.assertEqual(rec["verdict"], "verified")
                self.assertEqual(rec["axioms_clean"], 1)

                # Mutating verdict or axioms_clean must fail 409 immutable_acceptance_record
                with self.assertRaises(ArmadaError) as ctx:
                    store.record_acceptance("prob-1", sha, verdict="rejected", axioms_clean=False)
                self.assertEqual(ctx.exception.status_code, 409)
                self.assertEqual(ctx.exception.error_code, ERR_IMMUTABLE_ACCEPTANCE)

                # Updating submit receipt on already-verified row is permitted
                updated = store.record_acceptance(
                    "prob-1",
                    sha,
                    verdict="verified",
                    axioms_clean=True,
                    submit_receipt={"receipt": "ok-123"},
                    allow_receipt_update=True,
                )
                self.assertEqual(updated["submit_receipt"], {"receipt": "ok-123"})
                self.assertTrue(updated["submitted_at"])

    def test_contract_validators_and_errors(self) -> None:
        self.assertEqual(ARMADA_PROTOCOL_VERSION, 1)
        self.assertEqual(validate_node_id("Worker_01"), "worker_01")
        with self.assertRaises(ValueError):
            validate_node_id("../bad")
        self.assertEqual(validate_sha256("A" * 64), "a" * 64)
        with self.assertRaises(ValueError):
            validate_sha256("not-a-sha")
        self.assertEqual(validate_account_group("", "codex"), "codex:default")
        self.assertEqual(validate_account_group("Team.Alpha:1", "codex"), "team.alpha:1")
        with self.assertRaises(ValueError):
            validate_account_group("bad group!", "codex")
        err = CrossHarnessForbiddenError("blocked")
        self.assertEqual(err.status_code, 403)
        self.assertEqual(err.to_dict()["error"], ERR_CROSS_HARNESS_FORBIDDEN)

    def test_config_backward_compatibility_and_hygiene(self) -> None:
        # Simulate a v0.4.6 config lacking armada, node_agent, cargo_pack, and account_group
        legacy_v2 = copy.deepcopy(DEFAULT_CONFIG)
        legacy_v2["schema_version"] = CONFIG_SCHEMA_VERSION
        for sec in ("armada", "node_agent", "cargo_pack"):
            legacy_v2.pop(sec, None)
        legacy_v2["pools"] = [
            {
                "name": "codex-main",
                "harness": "codex",
                "model": "default",
                "effort": "default",
                "workers": 2,
                "tier": "any",
                "on_quota_hit": "cooldown_and_shift",
                "node_affinity": "any",
            }
        ]
        errs, _warns = validate_config_data(legacy_v2, require_schema_version=True)
        self.assertEqual(errs, [])

        with tempfile.TemporaryDirectory() as td:
            cfg = FleetConfig(legacy_v2, Path(td) / "fleet.config.json")
            self.assertEqual(cfg.armada_config["role"], "standalone")
            self.assertFalse(cfg.armada_config["enabled"])
            self.assertFalse(cfg.node_agent_config["enable_exec_search"])
            self.assertFalse(cfg.cargo_pack_config["auto_update"])
            self.assertEqual(effective_pool_account_group(cfg.pools[0]), "codex:default")
            self.assertTrue(str(cfg.paths.armada_db_file).endswith("armada.db"))

        # Reject non-loopback plaintext HTTP coordinator_url unless allow_insecure_http=True
        bad_coord = copy.deepcopy(DEFAULT_CONFIG)
        bad_coord["armada"]["coordinator_url"] = "http://203.0.113.50:8795"
        bad_errs, _ = validate_config_data(bad_coord, require_schema_version=True)
        self.assertTrue(any("https://" in e for e in bad_errs), bad_errs)

        # Reject metadata host even with allow_insecure_http=True
        meta_coord = copy.deepcopy(DEFAULT_CONFIG)
        meta_coord["armada"]["coordinator_url"] = "http://169.254.169.254:8795"
        meta_coord["armada"]["allow_insecure_http"] = True
        meta_errs, _ = validate_config_data(meta_coord, require_schema_version=True)
        self.assertTrue(any("metadata" in e or "link-local" in e for e in meta_errs), meta_errs)

        # Secrets & SQLite lock classification
        self.assertIn("LTS_NODE_TOKEN", SENSITIVE_SUBPROCESS_ENV_KEYS)
        self.assertIn("LTS_ARMADA_ADMIN_TOKEN", SENSITIVE_SUBPROCESS_ENV_KEYS)
        self.assertNotIn("secretvalue123", redact_text_secrets("X-LTS-Node-Token: secretvalue123"))
        for fname in ("armada.db", "armada.db-wal", "armada.db-shm", "armada.db.lock"):
            self.assertTrue(is_non_claim_lock_name(fname), fname)


if __name__ == "__main__":
    unittest.main()
