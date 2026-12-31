"""Token authentication, one-time join codes, revocation, and draining for Armada v0.5.0.

Python stdlib only — zero third-party dependencies.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from .contracts import (
    VALID_NODE_ROLES,
    VALID_NODE_SCOPES,
    ArmadaError,
    NotFoundError,
    ScopeDeniedError,
    UnauthorizedError,
    parse_utc_iso,
    utc_now_iso,
    validate_node_id,
)
from .store import ArmadaStore

_SALT_BYTES: int = 16
_TOKEN_BYTES: int = 48
_JOIN_CODE_BYTES: int = 24


def _iso_from_dt(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _hash_token(token: str) -> str:
    """Hash a node token with a fresh per-node random salt as `<salt_hex>:<sha256_hex>`."""
    salt_hex = secrets.token_hex(_SALT_BYTES)
    digest = hashlib.sha256(f"{salt_hex}:{token}".encode("utf-8")).hexdigest()
    return f"{salt_hex}:{digest}"


def _verify_token(token: str, stored_hash: str) -> bool:
    """Verify a plaintext token against `<salt_hex>:<sha256_hex>` in constant time."""
    if not token or not stored_hash or ":" not in stored_hash:
        return False
    parts = stored_hash.split(":", 1)
    if len(parts) != 2 or not parts[0] or not parts[1]:
        return False
    salt_hex, expected_hex = parts
    computed_hex = hashlib.sha256(f"{salt_hex}:{token}".encode("utf-8")).hexdigest()
    return hmac.compare_digest(computed_hex, expected_hex)


def _hash_join_code(code: str) -> str:
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


def _sanitize_node(node: dict[str, Any]) -> dict[str, Any]:
    out = dict(node)
    out.pop("token_hash", None)
    return out


def _normalize_scopes(scopes: list[str] | tuple[str, ...]) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for raw in scopes:
        scope = str(raw or "").strip().lower()
        if not scope:
            continue
        if scope not in VALID_NODE_SCOPES:
            raise ValueError(
                f"Invalid scope {raw!r}; expected one of {VALID_NODE_SCOPES}."
            )
        if scope not in seen:
            seen.add(scope)
            result.append(scope)
    return result


class ArmadaAuthManager:
    """Manages one-time join codes, per-node salted token auth, revocation, and draining."""

    def __init__(self, store: ArmadaStore) -> None:
        self.store = store

    def create_join_code(
        self,
        node_id: str,
        role: str,
        scopes: list[str] | tuple[str, ...],
        ttl_sec: int = 900,
        created_by: str = "admin",
    ) -> dict[str, Any]:
        """Issue a one-time enrollment code, persisting only its SHA-256 hash."""
        nid = validate_node_id(node_id)
        norm_role = str(role or "").strip().lower()
        if norm_role not in VALID_NODE_ROLES:
            raise ValueError(
                f"Invalid node role {role!r}; expected one of {VALID_NODE_ROLES}."
            )
        norm_scopes = _normalize_scopes(scopes)
        if isinstance(ttl_sec, bool):
            raise ValueError("ttl_sec must be an integer, not bool.")
        ttl_int = int(ttl_sec)
        if ttl_int < 60 or ttl_int > 86400:
            raise ValueError(f"ttl_sec must be between 60 and 86400, got {ttl_int}.")
        code = secrets.token_urlsafe(_JOIN_CODE_BYTES)
        code_hash = _hash_join_code(code)
        expires_at = _iso_from_dt(
            datetime.now(timezone.utc) + timedelta(seconds=ttl_int)
        )
        creator = str(created_by or "admin").strip() or "admin"

        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO join_codes (
                    code_hash, node_id, role, scopes_json, expires_at, consumed_at, created_by
                ) VALUES (?, ?, ?, ?, ?, '', ?)
                """,
                (
                    code_hash,
                    nid,
                    norm_role,
                    json.dumps(norm_scopes, separators=(",", ":")),
                    expires_at,
                    creator,
                ),
            )

        return {
            "code": code,
            "node_id": nid,
            "role": norm_role,
            "scopes": norm_scopes,
            "expires_at": expires_at,
        }

    def enroll_node(
        self,
        code: str,
        node_id: str,
        *,
        url: str = "",
        capabilities: list[str] | tuple[str, ...] = (),
        ram_total_gb: float = 0.0,
        cpu_cores: int = 0,
        toolchain_sha256: str = "",
    ) -> dict[str, Any]:
        """Atomically consume a join code, upsert the node, and return a fresh opaque token."""
        if not isinstance(code, str) or not code.strip():
            raise UnauthorizedError("Missing join code.")
        try:
            nid = validate_node_id(node_id)
        except ValueError as exc:
            raise UnauthorizedError("Invalid node_id for enrollment.") from exc

        code_hash = _hash_join_code(code.strip())
        caps: list[str] = []
        seen_caps: set[str] = set()
        for raw_cap in capabilities:
            cap = str(raw_cap or "").strip()
            if cap and cap not in seen_caps:
                seen_caps.add(cap)
                caps.append(cap)

        now_dt = datetime.now(timezone.utc)
        now_iso = _iso_from_dt(now_dt)

        with self.store.transaction(immediate=True) as conn:
            row = conn.execute(
                "SELECT code_hash, node_id, role, scopes_json, expires_at, consumed_at "
                "FROM join_codes WHERE code_hash = ?",
                (code_hash,),
            ).fetchone()
            if row is None:
                raise UnauthorizedError("Invalid join code.")
            if str(row["consumed_at"]):
                raise UnauthorizedError("Join code has already been consumed.")
            expires_dt = parse_utc_iso(str(row["expires_at"]))
            if expires_dt is None or expires_dt <= now_dt:
                raise UnauthorizedError("Join code has expired.")
            if str(row["node_id"]) != nid:
                raise UnauthorizedError("Join code does not match node_id.")

            cur = conn.execute(
                "UPDATE join_codes SET consumed_at = ? WHERE code_hash = ? AND consumed_at = ''",
                (now_iso, code_hash),
            )
            if cur.rowcount != 1:
                raise UnauthorizedError("Join code has already been consumed.")

            role = str(row["role"])
            try:
                loaded_scopes = json.loads(row["scopes_json"])
                scopes = list(loaded_scopes) if isinstance(loaded_scopes, list) else []
            except (ValueError, TypeError):
                scopes = []

            token = secrets.token_urlsafe(_TOKEN_BYTES)
            token_hash = _hash_token(token)

            self.store.upsert_node(
                nid,
                role=role,
                token_hash=token_hash,
                scopes=scopes,
                url=str(url or ""),
                capabilities=caps,
                ram_total_gb=float(ram_total_gb),
                cpu_cores=int(cpu_cores),
                toolchain_sha256=str(toolchain_sha256 or ""),
                state="online",
                last_heartbeat_at=now_iso,
            )

            seq_row = conn.execute(
                "SELECT COALESCE(MAX(seq), 0) AS max_seq FROM bus_events"
            ).fetchone()
            sync_seq = int(seq_row["max_seq"]) if seq_row is not None else 0

        return {
            "node_id": nid,
            "token": token,
            "role": role,
            "scopes": scopes,
            "state": "online",
            "sync_seq": sync_seq,
        }

    def authenticate(
        self,
        token: str,
        required_scopes: list[str] | tuple[str, ...] = (),
    ) -> dict[str, Any]:
        """Authenticate a node token via constant-time salted SHA-256 verification."""
        if not isinstance(token, str) or not token:
            raise UnauthorizedError("Missing node token.")

        candidates = self.store.list_nodes(include_revoked=False)
        matched: dict[str, Any] | None = None
        for node in candidates:
            stored_hash = str(node.get("token_hash") or "")
            if _verify_token(token, stored_hash) and matched is None:
                matched = node

        if matched is None:
            raise UnauthorizedError("Invalid or revoked node token.")

        node_scopes = {str(s).strip().lower() for s in matched.get("scopes", [])}
        if "admin" not in node_scopes:
            missing: list[str] = []
            for req_scope in required_scopes:
                s = str(req_scope or "").strip().lower()
                if s and s not in node_scopes:
                    missing.append(s)
            if missing:
                raise ScopeDeniedError(
                    f"Node {matched['node_id']!r} lacks required scope(s): {', '.join(missing)}.",
                    detail={
                        "node_id": matched["node_id"],
                        "missing_scopes": missing,
                    },
                )

        return _sanitize_node(matched)

    def revoke_node(self, node_id: str, reason: str = "") -> dict[str, Any]:
        """Revoke a node, clear its token hash, release active claims/leases, and emit an advisory."""
        nid = validate_node_id(node_id)
        revoked_at = utc_now_iso()
        clean_reason = str(reason or "").strip()

        with self.store.transaction(immediate=True) as conn:
            row = conn.execute(
                "SELECT node_id FROM nodes WHERE node_id = ?", (nid,)
            ).fetchone()
            if row is None:
                raise NotFoundError(f"Unknown node {nid!r}.")

            conn.execute(
                "UPDATE nodes SET state = 'revoked', token_hash = '', last_heartbeat_at = ? "
                "WHERE node_id = ?",
                (revoked_at, nid),
            )
            active_claims = conn.execute(
                "SELECT problem_id FROM claims WHERE node_id = ? AND status = 'active'",
                (nid,),
            ).fetchall()
            released_claims = len(active_claims)
            conn.execute(
                "UPDATE claims SET status = 'released', lease_expires_at = ? "
                "WHERE node_id = ? AND status = 'active'",
                (revoked_at, nid),
            )
            conn.execute(
                "UPDATE desk_leases SET state = 'released', expires_at = ? "
                "WHERE state = 'active' AND ("
                "  owner_node_id = ? "
                "  OR claim_problem_id IN (SELECT problem_id FROM claims WHERE node_id = ?)"
                ")",
                (revoked_at, nid, nid),
            )
            self.store.insert_bus_event(
                conn,
                event_id=f"node_revoked:{nid}:{secrets.token_hex(6)}",
                kind="advisory",
                harness="",
                problem_id="",
                payload={
                    "event": "node_revoked",
                    "node_id": nid,
                    "reason": clean_reason,
                    "revoked_at": revoked_at,
                    "released_claims": released_claims,
                },
            )

        return {
            "ok": True,
            "node_id": nid,
            "revoked_at": revoked_at,
            "released_claims": released_claims,
        }

    def set_node_draining(self, node_id: str, draining: bool = True) -> dict[str, Any]:
        """Toggle a node between `draining` and `online`, rejecting unknown or revoked nodes."""
        nid = validate_node_id(node_id)
        now_iso = utc_now_iso()
        target_state = "draining" if draining else "online"

        with self.store.transaction(immediate=True) as conn:
            row = conn.execute(
                "SELECT state FROM nodes WHERE node_id = ?", (nid,)
            ).fetchone()
            if row is None:
                raise NotFoundError(f"Unknown node {nid!r}.")
            if str(row["state"]) == "revoked":
                raise ArmadaError(
                    409,
                    "node_revoked",
                    f"Node {nid!r} is revoked and cannot change draining state.",
                )
            conn.execute(
                "UPDATE nodes SET state = ?, last_heartbeat_at = ? WHERE node_id = ?",
                (target_state, now_iso, nid),
            )

        updated = self.store.get_node(nid)
        assert updated is not None
        out = _sanitize_node(updated)
        out["ok"] = True
        return out
