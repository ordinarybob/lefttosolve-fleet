"""SQLite WAL backing store for the Armada v0.5.0 Coordinator (13 domain tables + schema_meta).

Uses Python stdlib `sqlite3` only with zero third-party dependencies.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from ..config import (
    is_link_or_junction,
    is_unc_or_network_path,
    redact_mapping,
    redact_text_secrets,
    redact_url_userinfo,
)
from .contracts import (
    ERR_IMMUTABLE_ACCEPTANCE,
    ERR_SCHEMA_MISMATCH,
    SERVER_DESK_LEASE_CAP,
    VALID_CHECK_MODES,
    VALID_NODE_ROLES,
    VALID_NODE_STATES,
    ArmadaError,
    ScopeDeniedError,
    parse_utc_iso,
    utc_now_iso,
    validate_node_id,
    validate_sha256,
)

SCHEMA_VERSION: int = 1
WAL_JOURNAL_SIZE_LIMIT_BYTES: int = 64 * 1024 * 1024  # 64 MiB
_SIDECAR_SUFFIXES: tuple[str, ...] = ("-wal", "-shm", "-journal")

ARMADA_DOMAIN_TABLES: tuple[str, ...] = (
    "nodes",
    "join_codes",
    "claims",
    "desk_leases",
    "acceptance_store",
    "findings",
    "finding_deps",
    "wave_batches",
    "quota_groups",
    "watchdog_state",
    "bus_events",
    "rescue_bundles",
    "node_olean_cache",
)

_DDL_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS schema_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS nodes (
        node_id TEXT PRIMARY KEY,
        role TEXT NOT NULL,
        token_hash TEXT NOT NULL DEFAULT '',
        scopes_json TEXT NOT NULL DEFAULT '[]',
        url TEXT NOT NULL DEFAULT '',
        capabilities_json TEXT NOT NULL DEFAULT '[]',
        ram_total_gb REAL NOT NULL DEFAULT 0.0,
        ram_free_gb REAL NOT NULL DEFAULT 0.0,
        cpu_cores INTEGER NOT NULL DEFAULT 0,
        slots_total INTEGER NOT NULL DEFAULT 0,
        slots_active INTEGER NOT NULL DEFAULT 0,
        latency_ms REAL NOT NULL DEFAULT 0.0,
        toolchain_sha256 TEXT NOT NULL DEFAULT '',
        state TEXT NOT NULL DEFAULT 'online',
        last_heartbeat_at TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS join_codes (
        code_hash TEXT PRIMARY KEY,
        node_id TEXT NOT NULL,
        role TEXT NOT NULL,
        scopes_json TEXT NOT NULL DEFAULT '[]',
        expires_at TEXT NOT NULL,
        consumed_at TEXT NOT NULL DEFAULT '',
        created_by TEXT NOT NULL DEFAULT 'admin'
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS claims (
        problem_id TEXT PRIMARY KEY,
        node_id TEXT NOT NULL,
        worker_id TEXT NOT NULL,
        harness TEXT NOT NULL,
        account_group TEXT NOT NULL,
        pool_name TEXT NOT NULL DEFAULT '',
        start_id INTEGER NOT NULL,
        status TEXT NOT NULL DEFAULT 'active',
        root_id TEXT NOT NULL DEFAULT '',
        depth INTEGER NOT NULL DEFAULT 0,
        lease_expires_at TEXT NOT NULL,
        acquired_at TEXT NOT NULL,
        heartbeat_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS desk_leases (
        problem_id TEXT PRIMARY KEY,
        claim_problem_id TEXT NOT NULL,
        server_lease_id TEXT NOT NULL DEFAULT '',
        owner_node_id TEXT NOT NULL,
        acquired_at TEXT NOT NULL,
        renewed_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        state TEXT NOT NULL DEFAULT 'active',
        FOREIGN KEY (claim_problem_id) REFERENCES claims(problem_id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS acceptance_store (
        problem_id TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        verdict TEXT NOT NULL,
        axioms_clean INTEGER NOT NULL DEFAULT 0,
        verifier_node_id TEXT NOT NULL DEFAULT '',
        check_mode TEXT NOT NULL DEFAULT 'full',
        elapsed_sec REAL NOT NULL DEFAULT 0.0,
        diagnostics_json TEXT NOT NULL DEFAULT '[]',
        verified_at TEXT NOT NULL DEFAULT '',
        submitted_at TEXT NOT NULL DEFAULT '',
        submit_receipt_json TEXT NOT NULL DEFAULT '',
        PRIMARY KEY (problem_id, sha256)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS findings (
        finding_id TEXT PRIMARY KEY,
        root_id TEXT NOT NULL,
        problem_id TEXT NOT NULL DEFAULT '',
        kind TEXT NOT NULL,
        summary TEXT NOT NULL,
        evidence_sha256 TEXT NOT NULL DEFAULT '',
        author_node_id TEXT NOT NULL,
        author_harness TEXT NOT NULL DEFAULT '',
        state TEXT NOT NULL DEFAULT 'active',
        created_at TEXT NOT NULL,
        invalidated_at TEXT NOT NULL DEFAULT '',
        invalidate_reason TEXT NOT NULL DEFAULT '',
        invalidated_by_node_id TEXT NOT NULL DEFAULT ''
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS finding_deps (
        parent_finding_id TEXT NOT NULL,
        child_finding_id TEXT NOT NULL,
        PRIMARY KEY (parent_finding_id, child_finding_id),
        FOREIGN KEY (parent_finding_id) REFERENCES findings(finding_id) ON DELETE CASCADE,
        FOREIGN KEY (child_finding_id) REFERENCES findings(finding_id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS wave_batches (
        wave_id TEXT PRIMARY KEY,
        root_id TEXT NOT NULL,
        parent_wave_id TEXT NOT NULL DEFAULT '',
        stage TEXT NOT NULL DEFAULT 'staging',
        members_json TEXT NOT NULL DEFAULT '[]',
        pr_or_batch_ref TEXT NOT NULL DEFAULT '',
        upstream_sha TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS quota_groups (
        account_group TEXT PRIMARY KEY,
        harness TEXT NOT NULL,
        state TEXT NOT NULL DEFAULT 'active',
        cooldown_until TEXT NOT NULL DEFAULT '',
        reason TEXT NOT NULL DEFAULT '',
        reported_by_node_id TEXT NOT NULL DEFAULT '',
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS watchdog_state (
        node_id TEXT NOT NULL,
        worker_id TEXT NOT NULL,
        harness TEXT NOT NULL,
        last_action TEXT NOT NULL DEFAULT '',
        last_decision_json TEXT NOT NULL DEFAULT '{}',
        stall_score REAL NOT NULL DEFAULT 0.0,
        consecutive_nudges INTEGER NOT NULL DEFAULT 0,
        backoff_until TEXT NOT NULL DEFAULT '',
        updated_at TEXT NOT NULL,
        PRIMARY KEY (node_id, worker_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS bus_events (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id TEXT NOT NULL UNIQUE,
        kind TEXT NOT NULL,
        harness TEXT NOT NULL DEFAULT '',
        problem_id TEXT NOT NULL DEFAULT '',
        payload_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS rescue_bundles (
        bundle_id TEXT PRIMARY KEY,
        problem_id TEXT NOT NULL,
        root_id TEXT NOT NULL DEFAULT '',
        origin_node_id TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        bytes INTEGER NOT NULL DEFAULT 0,
        storage_relpath TEXT NOT NULL,
        summary TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        claimed_by_node_id TEXT NOT NULL DEFAULT ''
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS node_olean_cache (
        node_id TEXT NOT NULL,
        cache_key TEXT NOT NULL,
        toolchain_sha256 TEXT NOT NULL DEFAULT '',
        root_id TEXT NOT NULL DEFAULT '',
        size_bytes INTEGER NOT NULL DEFAULT 0,
        last_hit_at TEXT NOT NULL DEFAULT '',
        warmed_at TEXT NOT NULL,
        PRIMARY KEY (node_id, cache_key),
        FOREIGN KEY (node_id) REFERENCES nodes(node_id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS handoff_receipts (
        event_id TEXT PRIMARY KEY,
        problem_id TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        node_id TEXT NOT NULL,
        harness TEXT NOT NULL DEFAULT '',
        payload_json TEXT NOT NULL DEFAULT '{}',
        status TEXT NOT NULL DEFAULT 'pending',
        result_json TEXT NOT NULL DEFAULT '',
        bus_seq INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_claims_node_status ON claims(node_id, status)",
    "CREATE INDEX IF NOT EXISTS idx_claims_root_id ON claims(root_id)",
    "CREATE INDEX IF NOT EXISTS idx_claims_status_lease ON claims(status, lease_expires_at)",
    "CREATE INDEX IF NOT EXISTS idx_desk_leases_state ON desk_leases(state)",
    "CREATE INDEX IF NOT EXISTS idx_findings_root_state ON findings(root_id, state)",
    "CREATE INDEX IF NOT EXISTS idx_findings_created_at ON findings(created_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_finding_deps_child ON finding_deps(child_finding_id)",
    "CREATE INDEX IF NOT EXISTS idx_wave_batches_root_stage ON wave_batches(root_id, stage)",
    "CREATE INDEX IF NOT EXISTS idx_wave_batches_stage_root ON wave_batches(stage, root_id)",
    "CREATE INDEX IF NOT EXISTS idx_wave_batches_parent_stage ON wave_batches(parent_wave_id, stage)",
    "CREATE INDEX IF NOT EXISTS idx_bus_events_kind_seq ON bus_events(kind, seq)",
    "CREATE INDEX IF NOT EXISTS idx_bus_events_problem_seq ON bus_events(problem_id, seq DESC)",
    "CREATE INDEX IF NOT EXISTS idx_rescue_problem ON rescue_bundles(problem_id)",
    "CREATE INDEX IF NOT EXISTS idx_olean_root_tc ON node_olean_cache(root_id, toolchain_sha256)",
    "CREATE INDEX IF NOT EXISTS idx_handoff_receipts_updated ON handoff_receipts(updated_at)",
)


def _json_dumps(obj: Any) -> str:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, allow_nan=False)


def _json_loads(raw: str | None, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return default


def _check_db_and_sidecar_paths(db_path: Path) -> None:
    """Reject UNC/network paths and symlinks/junctions on DB, parent dir, and WAL/SHM/journal sidecars."""
    for target in (db_path.parent, db_path):
        if is_unc_or_network_path(target):
            raise OSError(f"Refusing network/UNC Armada database path: {target}")
        if is_link_or_junction(target):
            raise OSError(f"Refusing symlink/junction Armada database path: {target}")
    for suffix in _SIDECAR_SUFFIXES:
        sidecar = db_path.with_name(db_path.name + suffix)
        if is_link_or_junction(sidecar):
            raise OSError(f"Refusing symlink/junction Armada sidecar path: {sidecar}")


def _chmod_private_posix(db_path: Path) -> None:
    """Restrict database and existing WAL/SHM/journal sidecars to owner read/write (0o600) on POSIX."""
    if os.name != "posix":
        return
    for target in (db_path, *(db_path.with_name(db_path.name + s) for s in _SIDECAR_SUFFIXES)):
        try:
            if target.exists() and not is_link_or_junction(target):
                os.chmod(target, 0o600)
        except OSError:
            pass


def _precreate_private_db_posix(db_path: Path) -> None:
    if os.name != "posix":
        return
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(os.fspath(db_path), flags, 0o600)
    os.close(fd)


def _row_to_node(row: sqlite3.Row, *, include_secrets: bool = True) -> dict[str, Any]:
    out = {
        "node_id": str(row["node_id"]),
        "role": str(row["role"]),
        "scopes": list(_json_loads(row["scopes_json"], [])),
        "url": redact_url_userinfo(str(row["url"])),
        "capabilities": list(_json_loads(row["capabilities_json"], [])),
        "ram_total_gb": float(row["ram_total_gb"]),
        "ram_free_gb": float(row["ram_free_gb"]),
        "cpu_cores": int(row["cpu_cores"]),
        "slots_total": int(row["slots_total"]),
        "slots_active": int(row["slots_active"]),
        "latency_ms": float(row["latency_ms"]),
        "toolchain_sha256": str(row["toolchain_sha256"]),
        "state": str(row["state"]),
        "last_heartbeat_at": str(row["last_heartbeat_at"]),
        "created_at": str(row["created_at"]),
    }
    if include_secrets:
        out["token_hash"] = str(row["token_hash"])
    return out


def _row_to_acceptance(row: sqlite3.Row) -> dict[str, Any]:
    receipt = _json_loads(row["submit_receipt_json"], None)
    return {
        "problem_id": str(row["problem_id"]),
        "sha256": str(row["sha256"]),
        "verdict": str(row["verdict"]),
        "axioms_clean": int(row["axioms_clean"]),
        "verifier_node_id": str(row["verifier_node_id"]),
        "check_mode": str(row["check_mode"]),
        "elapsed_sec": float(row["elapsed_sec"]),
        "diagnostics": list(_json_loads(row["diagnostics_json"], [])),
        "verified_at": str(row["verified_at"]),
        "submitted_at": str(row["submitted_at"]),
        "submit_receipt": receipt if isinstance(receipt, dict) else None,
    }


class ArmadaStore:
    """Thread-safe SQLite WAL backing store shared by Coordinator modules."""

    def __init__(self, db_path: Path | str, *, read_only: bool = False) -> None:
        raw_path = Path(db_path)
        _check_db_and_sidecar_paths(raw_path)
        self.read_only = bool(read_only)
        if not self.read_only:
            raw_path.parent.mkdir(parents=True, exist_ok=True)
            _check_db_and_sidecar_paths(raw_path)
            _precreate_private_db_posix(raw_path)
        elif not raw_path.exists():
            raise FileNotFoundError(f"Armada database not found: {raw_path}")

        self.db_path = raw_path.resolve()
        _check_db_and_sidecar_paths(self.db_path)
        self._lock = threading.RLock()
        self._closed = False
        self._tx_depth = 0
        self._tx_outer_immediate = False

        if self.read_only:
            uri = f"{self.db_path.as_uri()}?mode=ro"
            self._conn = sqlite3.connect(
                uri,
                uri=True,
                timeout=5.0,
                isolation_level=None,
                check_same_thread=False,
            )
        else:
            self._conn = sqlite3.connect(
                str(self.db_path),
                timeout=5.0,
                isolation_level=None,
                check_same_thread=False,
            )
        self._conn.row_factory = sqlite3.Row
        try:
            if self.read_only:
                self._init_read_only()
            else:
                self._init_pragmas_and_schema()
                _chmod_private_posix(self.db_path)
        except Exception:
            self._closed = True
            try:
                self._conn.close()
            except Exception:
                pass
            raise

    def _validate_schema_version_locked(self, cur: sqlite3.Cursor) -> None:
        row = cur.execute(
            "SELECT value FROM schema_meta WHERE key = 'schema_version'"
        ).fetchone()
        if row is None:
            raise ArmadaError(
                500,
                ERR_SCHEMA_MISMATCH,
                f"Armada database {self.db_path} is missing schema_version metadata.",
            )
        try:
            db_ver = int(row["value"])
        except (TypeError, ValueError) as exc:
            raise ArmadaError(
                500,
                ERR_SCHEMA_MISMATCH,
                f"Armada database {self.db_path} has invalid schema_version {row['value']!r}.",
            ) from exc
        if db_ver != SCHEMA_VERSION:
            raise ArmadaError(
                500,
                ERR_SCHEMA_MISMATCH,
                f"Armada database {self.db_path} schema_version {db_ver} != expected {SCHEMA_VERSION}.",
            )

    def _init_read_only(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA busy_timeout = 5000")
            cur.execute("PRAGMA query_only = ON")
            cur.execute("PRAGMA foreign_keys = ON")
            try:
                self._validate_schema_version_locked(cur)
            except sqlite3.OperationalError as exc:
                raise ArmadaError(
                    500,
                    ERR_SCHEMA_MISMATCH,
                    f"Armada database {self.db_path} schema is incompatible or uninitialized: {exc}",
                ) from exc

    def _init_pragmas_and_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA busy_timeout = 5000")
            mode_row = cur.execute("PRAGMA journal_mode = WAL").fetchone()
            mode_val = str(mode_row[0]).strip().lower() if mode_row else ""
            if mode_val != "wal":
                raise RuntimeError(
                    f"Failed to enable SQLite WAL mode for {self.db_path} (got {mode_val!r})."
                )
            cur.execute(f"PRAGMA journal_size_limit = {int(WAL_JOURNAL_SIZE_LIMIT_BYTES)}")
            cur.execute("PRAGMA synchronous = NORMAL")
            cur.execute("PRAGMA foreign_keys = ON")
            cur.execute("BEGIN IMMEDIATE")
            try:
                for stmt in _DDL_STATEMENTS:
                    cur.execute(stmt)
                # Lightweight forward-compatible column migration for v1 DBs.
                finding_cols = {
                    str(r["name"])
                    for r in cur.execute("PRAGMA table_info(findings)").fetchall()
                }
                if "invalidated_by_node_id" not in finding_cols:
                    cur.execute(
                        "ALTER TABLE findings ADD COLUMN invalidated_by_node_id TEXT NOT NULL DEFAULT ''"
                    )
                cur.execute(
                    "INSERT INTO schema_meta(key, value) VALUES('schema_version', ?) "
                    "ON CONFLICT(key) DO NOTHING",
                    (str(SCHEMA_VERSION),),
                )
                self._validate_schema_version_locked(cur)
                cur.execute("COMMIT")
            except Exception:
                if self._conn.in_transaction:
                    cur.execute("ROLLBACK")
                raise

    def __enter__(self) -> "ArmadaStore":
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.close()

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                self._conn.close()

    @contextmanager
    def transaction(self, immediate: bool = True) -> Iterator[sqlite3.Connection]:
        """Execute an atomic SQLite transaction serialized by the store lock."""
        with self._lock:
            if self._closed:
                raise RuntimeError("ArmadaStore is closed")
            if immediate and self.read_only:
                raise RuntimeError("Cannot start a write transaction on a read-only ArmadaStore.")
            if self._conn.in_transaction:
                if immediate and not self._tx_outer_immediate:
                    raise RuntimeError(
                        "Cannot nest an immediate=True transaction inside an immediate=False transaction."
                    )
                self._tx_depth += 1
                sp_name = f"armada_sp_{self._tx_depth}"
                self._conn.execute(f"SAVEPOINT {sp_name}")
                try:
                    yield self._conn
                    if self._conn.in_transaction:
                        self._conn.execute(f"RELEASE SAVEPOINT {sp_name}")
                except Exception:
                    if self._conn.in_transaction:
                        self._conn.execute(f"ROLLBACK TO SAVEPOINT {sp_name}")
                        self._conn.execute(f"RELEASE SAVEPOINT {sp_name}")
                    raise
                finally:
                    self._tx_depth -= 1
                return
            self._tx_outer_immediate = bool(immediate)
            self._tx_depth = 0
            self._conn.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
            try:
                yield self._conn
                if self._conn.in_transaction:
                    self._conn.execute("COMMIT")
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise
            finally:
                self._tx_outer_immediate = False
                self._tx_depth = 0

    def get_schema_version(self) -> int:
        with self.transaction(immediate=False) as conn:
            row = conn.execute(
                "SELECT value FROM schema_meta WHERE key = 'schema_version'"
            ).fetchone()
            return int(row["value"]) if row else 0

    def list_tables(self) -> list[str]:
        with self.transaction(immediate=False) as conn:
            rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' "
                "ORDER BY name"
            ).fetchall()
            return [str(r["name"]) for r in rows]

    def upsert_node(
        self,
        node_id: str,
        *,
        role: str,
        token_hash: str = "",
        scopes: list[str] | tuple[str, ...] = (),
        url: str = "",
        capabilities: list[str] | tuple[str, ...] = (),
        ram_total_gb: float = 0.0,
        ram_free_gb: float = 0.0,
        cpu_cores: int = 0,
        slots_total: int = 0,
        slots_active: int = 0,
        latency_ms: float = 0.0,
        toolchain_sha256: str = "",
        state: str = "online",
        last_heartbeat_at: str = "",
    ) -> dict[str, Any]:
        nid = validate_node_id(node_id)
        if role not in VALID_NODE_ROLES:
            raise ValueError(f"Invalid node role {role!r}; expected one of {VALID_NODE_ROLES}")
        if state not in VALID_NODE_STATES:
            raise ValueError(f"Invalid node state {state!r}; expected one of {VALID_NODE_STATES}")
        now = utc_now_iso()
        hb = last_heartbeat_at or now
        with self.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO nodes (
                    node_id, role, token_hash, scopes_json, url, capabilities_json,
                    ram_total_gb, ram_free_gb, cpu_cores, slots_total, slots_active,
                    latency_ms, toolchain_sha256, state, last_heartbeat_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(node_id) DO UPDATE SET
                    role = excluded.role,
                    token_hash = CASE WHEN excluded.token_hash != '' THEN excluded.token_hash ELSE nodes.token_hash END,
                    scopes_json = excluded.scopes_json,
                    url = excluded.url,
                    capabilities_json = excluded.capabilities_json,
                    ram_total_gb = excluded.ram_total_gb,
                    ram_free_gb = excluded.ram_free_gb,
                    cpu_cores = excluded.cpu_cores,
                    slots_total = excluded.slots_total,
                    slots_active = excluded.slots_active,
                    latency_ms = excluded.latency_ms,
                    toolchain_sha256 = excluded.toolchain_sha256,
                    state = excluded.state,
                    last_heartbeat_at = excluded.last_heartbeat_at
                """,
                (
                    nid,
                    role,
                    str(token_hash or ""),
                    _json_dumps(list(scopes)),
                    str(url or ""),
                    _json_dumps(list(capabilities)),
                    float(ram_total_gb),
                    float(ram_free_gb),
                    int(cpu_cores),
                    int(slots_total),
                    int(slots_active),
                    float(latency_ms),
                    str(toolchain_sha256 or ""),
                    state,
                    hb,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM nodes WHERE node_id = ?", (nid,)).fetchone()
            assert row is not None
            return _row_to_node(row)

    def get_node(self, node_id: str, *, include_secrets: bool = False) -> dict[str, Any] | None:
        nid = validate_node_id(node_id)
        with self.transaction(immediate=False) as conn:
            row = conn.execute("SELECT * FROM nodes WHERE node_id = ?", (nid,)).fetchone()
            return _row_to_node(row, include_secrets=include_secrets) if row is not None else None

    def list_nodes(
        self,
        *,
        include_revoked: bool = False,
        include_secrets: bool = False,
    ) -> list[dict[str, Any]]:
        with self.transaction(immediate=False) as conn:
            if include_revoked:
                rows = conn.execute("SELECT * FROM nodes ORDER BY node_id").fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM nodes WHERE state != 'revoked' ORDER BY node_id"
                ).fetchall()
            return [_row_to_node(r, include_secrets=include_secrets) for r in rows]

    def record_acceptance(
        self,
        problem_id: str,
        sha256: str,
        *,
        verdict: str,
        axioms_clean: bool | int,
        verifier_node_id: str = "",
        check_mode: str = "full",
        elapsed_sec: float = 0.0,
        diagnostics: list[str] | tuple[str, ...] = (),
        submitted_at: str = "",
        submit_receipt: dict[str, Any] | None = None,
        allow_receipt_update: bool = False,
        allow_override_rejected: bool = True,
        override_reason: str = "",
    ) -> dict[str, Any]:
        """Insert or update an acceptance_store row while enforcing immutability of verified verdicts."""
        pid = str(problem_id or "").strip()
        if not pid:
            raise ValueError("problem_id must be non-empty")
        digest = validate_sha256(sha256)
        v_norm = str(verdict or "").strip().lower()
        if v_norm not in ("verified", "rejected", "pending"):
            raise ValueError(f"Invalid acceptance verdict {verdict!r}")
        mode_norm = str(check_mode or "full").strip().lower()
        if mode_norm not in VALID_CHECK_MODES:
            raise ValueError(
                f"Invalid check_mode {check_mode!r}; expected one of {VALID_CHECK_MODES}."
            )
        if not isinstance(axioms_clean, (bool, int)):
            raise ValueError("axioms_clean must be a bool or int.")
        ax_int = 1 if axioms_clean else 0
        if v_norm == "verified" and not ax_int:
            raise ValueError("Cannot record verdict='verified' when axioms_clean is false.")
        if v_norm == "verified" and mode_norm != "full":
            raise ValueError("Cannot record verdict='verified' unless check_mode='full'.")
        now = utc_now_iso()
        receipt_json = _json_dumps(redact_mapping(submit_receipt)) if submit_receipt is not None else ""
        sub_at = str(submitted_at or "")
        safe_diags = [redact_text_secrets(str(d)) for d in diagnostics]
        clean_override = redact_text_secrets(str(override_reason or "").strip())

        with self.transaction(immediate=True) as conn:
            existing = conn.execute(
                "SELECT * FROM acceptance_store WHERE problem_id = ? AND sha256 = ?",
                (pid, digest),
            ).fetchone()
            if existing is not None and str(existing["verdict"]) == "rejected" and v_norm == "verified":
                if not allow_override_rejected:
                    raise ScopeDeniedError(
                        f"Only coordinator/admin may override rejected acceptance record for ({pid}, {digest[:12]})."
                    )
                if clean_override:
                    safe_diags = [*safe_diags, f"override_reason: {clean_override}"]

            if existing is not None and str(existing["verdict"]) == "verified":
                if v_norm != "verified" or ax_int != int(existing["axioms_clean"]):
                    raise ArmadaError(
                        409,
                        ERR_IMMUTABLE_ACCEPTANCE,
                        f"Cannot mutate verified acceptance record for ({pid}, {digest[:12]}).",
                    )
                existing_submitted_at = str(existing["submitted_at"] or "")
                existing_receipt_json = str(existing["submit_receipt_json"] or "")
                if not allow_receipt_update:
                    if (sub_at and existing_submitted_at and sub_at != existing_submitted_at) or (
                        receipt_json and existing_receipt_json and receipt_json != existing_receipt_json
                    ):
                        raise ArmadaError(
                            409,
                            ERR_IMMUTABLE_ACCEPTANCE,
                            f"Cannot overwrite submission receipt for verified record ({pid}, {digest[:12]}).",
                        )
                elif sub_at or receipt_json:
                    conn.execute(
                        "UPDATE acceptance_store SET submitted_at = ?, submit_receipt_json = ? "
                        "WHERE problem_id = ? AND sha256 = ?",
                        (
                            sub_at or existing_submitted_at or now,
                            receipt_json or existing_receipt_json,
                            pid,
                            digest,
                        ),
                    )
                updated = conn.execute(
                    "SELECT * FROM acceptance_store WHERE problem_id = ? AND sha256 = ?",
                    (pid, digest),
                ).fetchone()
                assert updated is not None
                return _row_to_acceptance(updated)

            verified_at = now if v_norm == "verified" else ""
            conn.execute(
                """
                INSERT INTO acceptance_store (
                    problem_id, sha256, verdict, axioms_clean, verifier_node_id,
                    check_mode, elapsed_sec, diagnostics_json, verified_at,
                    submitted_at, submit_receipt_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(problem_id, sha256) DO UPDATE SET
                    verdict = excluded.verdict,
                    axioms_clean = excluded.axioms_clean,
                    verifier_node_id = excluded.verifier_node_id,
                    check_mode = excluded.check_mode,
                    elapsed_sec = excluded.elapsed_sec,
                    diagnostics_json = excluded.diagnostics_json,
                    verified_at = CASE WHEN excluded.verified_at != '' THEN excluded.verified_at ELSE acceptance_store.verified_at END,
                    submitted_at = CASE WHEN excluded.submitted_at != '' THEN excluded.submitted_at ELSE acceptance_store.submitted_at END,
                    submit_receipt_json = CASE WHEN excluded.submit_receipt_json != '' THEN excluded.submit_receipt_json ELSE acceptance_store.submit_receipt_json END
                """,
                (
                    pid,
                    digest,
                    v_norm,
                    ax_int,
                    str(verifier_node_id or ""),
                    mode_norm,
                    float(elapsed_sec),
                    _json_dumps(safe_diags),
                    verified_at,
                    sub_at,
                    receipt_json,
                ),
            )
            row = conn.execute(
                "SELECT * FROM acceptance_store WHERE problem_id = ? AND sha256 = ?",
                (pid, digest),
            ).fetchone()
            assert row is not None
            return _row_to_acceptance(row)

    def get_acceptance(self, problem_id: str, sha256: str) -> dict[str, Any] | None:
        pid = str(problem_id or "").strip()
        digest = validate_sha256(sha256)
        with self.transaction(immediate=False) as conn:
            row = conn.execute(
                "SELECT * FROM acceptance_store WHERE problem_id = ? AND sha256 = ?",
                (pid, digest),
            ).fetchone()
            return _row_to_acceptance(row) if row is not None else None

    def insert_bus_event(
        self,
        conn: sqlite3.Connection,
        *,
        event_id: str,
        kind: str,
        harness: str = "",
        problem_id: str = "",
        payload: dict[str, Any] | None = None,
    ) -> int:
        """Insert a bus event idempotently on `event_id` and return its monotonic `seq`."""
        eid = str(event_id or "").strip()
        if not eid:
            raise ValueError("event_id must be non-empty")
        now = utc_now_iso()
        clean_payload = redact_mapping(payload or {})
        conn.execute(
            """
            INSERT OR IGNORE INTO bus_events (
                event_id, kind, harness, problem_id, payload_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                eid,
                str(kind or "advisory").strip().lower(),
                redact_text_secrets(str(harness or "").strip().lower()),
                redact_text_secrets(str(problem_id or "").strip()),
                _json_dumps(clean_payload),
                now,
            ),
        )
        row = conn.execute("SELECT seq FROM bus_events WHERE event_id = ?", (eid,)).fetchone()
        assert row is not None
        return int(row["seq"])

    def query_bus_events(self, *, since_seq: int = 0, limit: int = 200) -> list[dict[str, Any]]:
        safe_limit = max(1, min(1000, int(limit)))
        with self.transaction(immediate=False) as conn:
            rows = conn.execute(
                "SELECT seq, event_id, kind, harness, problem_id, payload_json, created_at "
                "FROM bus_events WHERE seq > ? ORDER BY seq ASC LIMIT ?",
                (int(since_seq), safe_limit),
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                payload = _json_loads(r["payload_json"], {})
                out.append(
                    {
                        "seq": int(r["seq"]),
                        "event_id": str(r["event_id"]),
                        "kind": str(r["kind"]),
                        "harness": str(r["harness"]),
                        "problem_id": str(r["problem_id"]),
                        "payload": payload if isinstance(payload, dict) else {},
                        "created_at": str(r["created_at"]),
                    }
                )
            return out

    def record_olean_cache(
        self,
        node_id: str,
        cache_key: str,
        *,
        toolchain_sha256: str = "",
        root_id: str = "",
        size_bytes: int = 0,
    ) -> None:
        nid = validate_node_id(node_id)
        ck = str(cache_key or "").strip()
        if not ck:
            raise ValueError("cache_key must be non-empty")
        now = utc_now_iso()
        with self.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO node_olean_cache (
                    node_id, cache_key, toolchain_sha256, root_id, size_bytes, last_hit_at, warmed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(node_id, cache_key) DO UPDATE SET
                    toolchain_sha256 = excluded.toolchain_sha256,
                    root_id = excluded.root_id,
                    size_bytes = excluded.size_bytes,
                    last_hit_at = excluded.last_hit_at
                """,
                (nid, ck, str(toolchain_sha256 or ""), str(root_id or ""), max(0, int(size_bytes)), now, now),
            )

    def sync_node_warm_roots(
        self,
        node_id: str,
        warm_roots: Sequence[str],
        *,
        toolchain_sha256: str = "",
    ) -> dict[str, int]:
        """Reconcile a node's `root:*` cache entries in a single write tx, skipping unchanged rows."""
        nid = validate_node_id(node_id)
        tc = str(toolchain_sha256 or "").strip()
        desired: dict[str, str] = {}
        for raw_root in warm_roots:
            rid = str(raw_root or "").strip()
            if rid:
                desired[f"root:{rid}"] = rid

        with self.transaction(immediate=False) as conn:
            existing_rows = conn.execute(
                "SELECT cache_key, toolchain_sha256, root_id FROM node_olean_cache "
                "WHERE node_id = ? AND cache_key LIKE 'root:%'",
                (nid,),
            ).fetchall()
        existing = {
            str(r["cache_key"]): (str(r["toolchain_sha256"]), str(r["root_id"]))
            for r in existing_rows
        }
        to_upsert = [
            (ck, rid)
            for ck, rid in desired.items()
            if existing.get(ck) != (tc, rid)
        ]
        to_delete = [ck for ck in existing if ck not in desired]
        if not to_upsert and not to_delete:
            return {"inserted_or_updated": 0, "deleted": 0}

        now = utc_now_iso()
        with self.transaction(immediate=True) as conn:
            cur_rows = conn.execute(
                "SELECT cache_key, toolchain_sha256, root_id FROM node_olean_cache "
                "WHERE node_id = ? AND cache_key LIKE 'root:%'",
                (nid,),
            ).fetchall()
            cur_map = {
                str(r["cache_key"]): (str(r["toolchain_sha256"]), str(r["root_id"]))
                for r in cur_rows
            }
            upserted = 0
            for ck, rid in desired.items():
                if cur_map.get(ck) == (tc, rid):
                    continue
                conn.execute(
                    """
                    INSERT INTO node_olean_cache (
                        node_id, cache_key, toolchain_sha256, root_id, size_bytes, last_hit_at, warmed_at
                    ) VALUES (?, ?, ?, ?, 0, ?, ?)
                    ON CONFLICT(node_id, cache_key) DO UPDATE SET
                        toolchain_sha256 = excluded.toolchain_sha256,
                        root_id = excluded.root_id,
                        last_hit_at = excluded.last_hit_at
                    """,
                    (nid, ck, tc, rid, now, now),
                )
                upserted += 1
            deleted = 0
            for ck in cur_map:
                if ck not in desired:
                    conn.execute(
                        "DELETE FROM node_olean_cache WHERE node_id = ? AND cache_key = ?",
                        (nid, ck),
                    )
                    deleted += 1
            return {"inserted_or_updated": upserted, "deleted": deleted}

    def warm_nodes_for_root(self, root_id: str, toolchain_sha256: str = "") -> set[str]:
        rid = str(root_id or "").strip()
        if not rid:
            return set()
        tc = str(toolchain_sha256 or "").strip()
        with self.transaction(immediate=False) as conn:
            if tc:
                rows = conn.execute(
                    "SELECT DISTINCT node_id FROM node_olean_cache WHERE root_id = ? AND toolchain_sha256 = ?",
                    (rid, tc),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT DISTINCT node_id FROM node_olean_cache WHERE root_id = ?",
                    (rid,),
                ).fetchall()
            return {str(r["node_id"]) for r in rows}

    def snapshot_summary(
        self,
        *,
        include_revoked: bool = False,
        include_details: bool = True,
        wave_limit: int = 200,
    ) -> dict[str, Any]:
        """Return the canonical read-only topology/status snapshot without taking write locks."""
        safe_wave_limit = max(1, min(1000, int(wave_limit)))
        now_dt = datetime.now(timezone.utc)
        with self.transaction(immediate=False) as conn:
            if include_revoked:
                node_rows = conn.execute("SELECT * FROM nodes ORDER BY node_id").fetchall()
            else:
                node_rows = conn.execute(
                    "SELECT * FROM nodes WHERE state != 'revoked' ORDER BY node_id"
                ).fetchall()
            nodes = [_row_to_node(r, include_secrets=False) for r in node_rows]

            claim_rows = conn.execute(
                "SELECT problem_id, node_id, worker_id, harness, account_group, pool_name, "
                "start_id, status, root_id, depth, lease_expires_at, acquired_at, heartbeat_at "
                "FROM claims WHERE status = 'active' ORDER BY problem_id"
            ).fetchall()
            active_claims: list[dict[str, Any]] = []
            for r in claim_rows:
                exp_dt = parse_utc_iso(str(r["lease_expires_at"]))
                if exp_dt is None or exp_dt > now_dt:
                    active_claims.append(dict(r))

            dl_rows = conn.execute(
                "SELECT expires_at FROM desk_leases WHERE state = 'active'"
            ).fetchall()
            desk_leases_active = sum(
                1
                for r in dl_rows
                if (parse_utc_iso(str(r["expires_at"])) is None or parse_utc_iso(str(r["expires_at"])) > now_dt)
            )

            qg_rows = conn.execute(
                "SELECT * FROM quota_groups ORDER BY account_group ASC"
            ).fetchall()
            quota_groups: list[dict[str, Any]] = []
            for r in qg_rows:
                st = str(r["state"])
                cd_until = str(r["cooldown_until"] or "")
                reason = str(r["reason"] or "")
                if st == "cooldown" and cd_until:
                    cd_dt = parse_utc_iso(cd_until)
                    if cd_dt is not None and cd_dt <= now_dt:
                        st = "active"
                        cd_until = ""
                        reason = ""
                quota_groups.append(
                    {
                        "account_group": str(r["account_group"]),
                        "harness": str(r["harness"]),
                        "state": st,
                        "cooldown_until": cd_until,
                        "reason": reason,
                        "reported_by_node_id": str(r["reported_by_node_id"]),
                        "updated_at": str(r["updated_at"]),
                    }
                )

            wave_counts: dict[str, int] = {}
            for r in conn.execute(
                "SELECT stage, COUNT(*) AS cnt FROM wave_batches GROUP BY stage"
            ).fetchall():
                wave_counts[str(r["stage"])] = int(r["cnt"])

            waves: list[dict[str, Any]] = []
            if include_details:
                for r in conn.execute(
                    "SELECT * FROM wave_batches ORDER BY created_at DESC, rowid DESC LIMIT ?",
                    (safe_wave_limit,),
                ).fetchall():
                    loaded = _json_loads(r["members_json"], [])
                    waves.append(
                        {
                            "wave_id": str(r["wave_id"]),
                            "root_id": str(r["root_id"]),
                            "parent_wave_id": str(r["parent_wave_id"]),
                            "stage": str(r["stage"]),
                            "members": list(loaded) if isinstance(loaded, list) else [],
                            "pr_or_batch_ref": str(r["pr_or_batch_ref"]),
                            "upstream_sha": str(r["upstream_sha"]),
                            "created_at": str(r["created_at"]),
                            "updated_at": str(r["updated_at"]),
                        }
                    )

            seq_row = conn.execute("SELECT COALESCE(MAX(seq), 0) AS max_seq FROM bus_events").fetchone()
            latest_seq = int(seq_row["max_seq"]) if seq_row is not None else 0

        return {
            "ok": True,
            "nodes": nodes,
            "claims": active_claims if include_details else [],
            "active_claims_count": len(active_claims),
            "desk_leases_active": desk_leases_active,
            "desk_lease_cap": SERVER_DESK_LEASE_CAP,
            "quota_groups": quota_groups,
            "waves": waves,
            "waves_summary": wave_counts,
            "latest_seq": latest_seq,
        }

    def reap_stale_pending_handoffs(self, *, ttl_sec: float = 300.0) -> int:
        """Delete stale `pending` handoff receipts older than `ttl_sec` so retries can proceed."""
        cutoff = (datetime.now(timezone.utc) - timedelta(seconds=max(1.0, float(ttl_sec)))).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        with self.transaction(immediate=True) as conn:
            cur = conn.execute(
                "DELETE FROM handoff_receipts WHERE status = 'pending' AND updated_at < ?",
                (cutoff,),
            )
            return max(0, cur.rowcount)

    def prune_old_data(
        self,
        *,
        rescue_dir: Path | None = None,
        join_code_retention_sec: int = 86400,
        bus_retention_days: int = 30,
        max_bus_events: int = 100000,
        claim_retention_days: int = 14,
        olean_cache_retention_days: int = 14,
        watchdog_retention_days: int = 30,
        rescue_retention_days: int = 14,
        max_rescue_total_bytes: int = 1024 * 1024 * 1024,
        pending_handoff_ttl_sec: float = 300.0,
    ) -> dict[str, int]:
        """Prune expired join codes, aged rows, stale pending handoffs, and expired/over-quota rescue bundles."""
        now_dt = datetime.now(timezone.utc)
        jc_cutoff = (now_dt - timedelta(seconds=max(0, int(join_code_retention_sec)))).strftime("%Y-%m-%dT%H:%M:%SZ")
        bus_cutoff = (now_dt - timedelta(days=max(1, int(bus_retention_days)))).strftime("%Y-%m-%dT%H:%M:%SZ")
        claim_cutoff = (now_dt - timedelta(days=max(1, int(claim_retention_days)))).strftime("%Y-%m-%dT%H:%M:%SZ")
        olean_cutoff = (now_dt - timedelta(days=max(1, int(olean_cache_retention_days)))).strftime("%Y-%m-%dT%H:%M:%SZ")
        wd_cutoff = (now_dt - timedelta(days=max(1, int(watchdog_retention_days)))).strftime("%Y-%m-%dT%H:%M:%SZ")
        rescue_cutoff = (now_dt - timedelta(days=max(1, int(rescue_retention_days)))).strftime("%Y-%m-%dT%H:%M:%SZ")
        pending_cutoff = (now_dt - timedelta(seconds=max(1.0, float(pending_handoff_ttl_sec)))).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )

        counts: dict[str, int] = {}
        files_to_unlink: list[str] = []

        with self.transaction(immediate=True) as conn:
            cur = conn.execute(
                "DELETE FROM join_codes WHERE (consumed_at != '' AND consumed_at < ?) OR expires_at < ?",
                (jc_cutoff, jc_cutoff),
            )
            counts["join_codes"] = max(0, cur.rowcount)

            cur = conn.execute("DELETE FROM bus_events WHERE created_at < ?", (bus_cutoff,))
            bus_del = max(0, cur.rowcount)
            if max_bus_events > 0:
                seq_row = conn.execute(
                    "SELECT seq FROM bus_events ORDER BY seq DESC LIMIT 1 OFFSET ?",
                    (int(max_bus_events),),
                ).fetchone()
                if seq_row is not None:
                    cur2 = conn.execute("DELETE FROM bus_events WHERE seq <= ?", (int(seq_row["seq"]),))
                    bus_del += max(0, cur2.rowcount)
            counts["bus_events"] = bus_del

            cur = conn.execute(
                "DELETE FROM node_olean_cache WHERE (last_hit_at != '' AND last_hit_at < ?) OR (last_hit_at = '' AND warmed_at < ?)",
                (olean_cutoff, olean_cutoff),
            )
            counts["node_olean_cache"] = max(0, cur.rowcount)

            cur = conn.execute("DELETE FROM watchdog_state WHERE updated_at < ?", (wd_cutoff,))
            counts["watchdog_state"] = max(0, cur.rowcount)

            cur = conn.execute(
                "DELETE FROM claims WHERE status != 'active' AND heartbeat_at < ? "
                "AND problem_id NOT IN (SELECT claim_problem_id FROM desk_leases WHERE state = 'active')",
                (claim_cutoff,),
            )
            counts["claims"] = max(0, cur.rowcount)

            cur = conn.execute(
                "DELETE FROM handoff_receipts WHERE "
                "(status = 'completed' AND updated_at < ?) OR (status = 'pending' AND updated_at < ?)",
                (bus_cutoff, pending_cutoff),
            )
            counts["handoff_receipts"] = max(0, cur.rowcount)

            old_bundles = conn.execute(
                "SELECT bundle_id, storage_relpath FROM rescue_bundles WHERE created_at < ?",
                (rescue_cutoff,),
            ).fetchall()
            rescue_del = 0
            for b in old_bundles:
                conn.execute("DELETE FROM rescue_bundles WHERE bundle_id = ?", (str(b["bundle_id"]),))
                files_to_unlink.append(str(b["storage_relpath"]))
                rescue_del += 1

            if max_rescue_total_bytes >= 0:
                remaining_bundles = conn.execute(
                    "SELECT bundle_id, storage_relpath, bytes FROM rescue_bundles "
                    "ORDER BY created_at DESC, rowid DESC"
                ).fetchall()
                running = 0
                for b in remaining_bundles:
                    sz = max(0, int(b["bytes"] or 0))
                    if running + sz > max_rescue_total_bytes:
                        conn.execute("DELETE FROM rescue_bundles WHERE bundle_id = ?", (str(b["bundle_id"]),))
                        files_to_unlink.append(str(b["storage_relpath"]))
                        rescue_del += 1
                    else:
                        running += sz
            counts["rescue_bundles"] = rescue_del

        unlinked = 0
        if rescue_dir is not None and files_to_unlink:
            raw_dir = Path(rescue_dir)
            if not is_link_or_junction(raw_dir) and raw_dir.is_dir():
                base = raw_dir.resolve()
                for rel in files_to_unlink:
                    if not rel or "/" in rel or "\\" in rel or ".." in rel:
                        continue
                    target = base / rel
                    if is_link_or_junction(target):
                        continue
                    try:
                        if target.resolve().parent == base and target.is_file():
                            target.unlink(missing_ok=True)
                            unlinked += 1
                    except OSError:
                        pass
        counts["rescue_files_unlinked"] = unlinked
        return counts
