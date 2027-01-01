"""Adapter wrapping any `ComputeBackend` plugin as an Armada virtual compute node.

Python stdlib only — zero third-party dependencies.
"""
from __future__ import annotations

import dataclasses
import logging
import math
import re
import time
from pathlib import Path
from typing import Any

from ..armada.contracts import ArmadaError, validate_node_id
from ..backend import BackendHealth, ComputeBackend
from ..config import sanitize_error_for_client

_LOG = logging.getLogger(__name__)
_SAFE_ID_RE = re.compile(r"[^a-z0-9_-]+")


def _derive_node_id(backend: Any, explicit: str | None) -> str:
    if explicit is not None:
        return validate_node_id(explicit)
    raw = str(getattr(backend, "name", "") or "plugin").strip().lower()
    cleaned = _SAFE_ID_RE.sub("-", raw).strip("-_") or "plugin"
    return validate_node_id(f"plugin-{cleaned}"[:64].rstrip("-_"))


def _nonneg_int(val: Any, default: int = 0) -> int:
    if isinstance(val, bool):
        return default
    try:
        iv = int(val)
    except (TypeError, ValueError, OverflowError):
        return default
    return max(0, iv)


def _nonneg_float(val: Any, default: float = 0.0) -> float:
    if isinstance(val, bool):
        return default
    try:
        fv = float(val)
    except (TypeError, ValueError, OverflowError):
        return default
    if not math.isfinite(fv) or fv < 0.0:
        return default
    return fv


def _serialize_result(res: Any) -> dict[str, Any]:
    if isinstance(res, dict):
        out = dict(res)
    elif hasattr(res, "to_dict") and callable(res.to_dict):
        converted = res.to_dict()
        out = dict(converted) if isinstance(converted, dict) else {"value": converted}
    elif dataclasses.is_dataclass(res) and not isinstance(res, type):
        out = {}
        for f in dataclasses.fields(res):
            val = getattr(res, f.name)
            out[f.name] = str(val) if isinstance(val, Path) else val
    else:
        raise ArmadaError(
            502,
            "invalid_plugin_result",
            f"Plugin returned unsupported result type {type(res).__name__}.",
        )
    if "ok" not in out and "exit_code" in out:
        try:
            out["ok"] = (int(out["exit_code"]) == 0)
        except (TypeError, ValueError):
            out["ok"] = False
    return out


class VirtualPluginNodeAdapter:
    """Exposes a `ComputeBackend` plugin as an Armada `virtual_plugin` node."""

    def __init__(self, backend: ComputeBackend, *, node_id: str | None = None) -> None:
        if backend is None or (
            not callable(getattr(backend, "compile", None))
            and not callable(getattr(backend, "verify", None))
        ):
            raise TypeError("backend must expose callable compile() and/or verify().")
        self.backend = backend
        self.node_id = _derive_node_id(backend, node_id)

    def capabilities(self) -> list[str]:
        """Return Armada capability names supported by the wrapped plugin."""
        caps: list[str] = []
        if callable(getattr(self.backend, "compile", None)):
            caps.extend(("compile", "check_fast"))
        if callable(getattr(self.backend, "verify", None)):
            caps.extend(("verify", "verify_full"))
        return caps

    def as_node_record(self) -> dict[str, Any]:
        """Normalize `health_check()` and `capacity()` into an Armada `NodeRecord` dict."""
        t0 = time.monotonic()
        health_dict: dict[str, Any] = {"ok": False, "latency_ms": 0.0, "total_slots": 0, "free_slots": 0}
        health_fn = getattr(self.backend, "health_check", None)
        if callable(health_fn):
            try:
                raw_health = health_fn()
                measured_ms = (time.monotonic() - t0) * 1000.0
                if isinstance(raw_health, BackendHealth):
                    health_dict = raw_health.to_dict()
                elif hasattr(raw_health, "to_dict") and callable(raw_health.to_dict):
                    conv = raw_health.to_dict()
                    health_dict = dict(conv) if isinstance(conv, dict) else {"ok": False}
                elif isinstance(raw_health, dict):
                    health_dict = dict(raw_health)
                elif isinstance(raw_health, tuple) and len(raw_health) >= 1:
                    health_dict = {"ok": bool(raw_health[0]), "latency_ms": measured_ms}
                else:
                    health_dict = {"ok": False, "latency_ms": measured_ms}
                if "latency_ms" not in health_dict:
                    health_dict["latency_ms"] = measured_ms
            except Exception as exc:
                _LOG.warning(
                    "Plugin %s health_check() failed: %s",
                    self.node_id,
                    sanitize_error_for_client(exc),
                )
                health_dict = {"ok": False, "latency_ms": (time.monotonic() - t0) * 1000.0}

        cap_dict: dict[str, Any] = {}
        cap_fn = getattr(self.backend, "capacity", None)
        if callable(cap_fn):
            try:
                raw_cap = cap_fn()
                if isinstance(raw_cap, dict) and raw_cap.get("ok", True) is not False:
                    cap_dict = dict(raw_cap)
            except Exception as exc:
                _LOG.warning(
                    "Plugin %s capacity() failed: %s",
                    self.node_id,
                    sanitize_error_for_client(exc),
                )
                cap_dict = {}

        if "total_slots" in cap_dict:
            slots_total = _nonneg_int(cap_dict.get("total_slots"), 0)
        elif "compile_slots_max" in cap_dict:
            slots_total = _nonneg_int(cap_dict.get("compile_slots_max"), 0)
        else:
            slots_total = _nonneg_int(health_dict.get("total_slots"), 0)

        if "active_slots" in cap_dict:
            slots_active = _nonneg_int(cap_dict.get("active_slots"), 0)
        elif "compile_slots_active" in cap_dict:
            slots_active = _nonneg_int(cap_dict.get("compile_slots_active"), 0)
        else:
            free_slots = _nonneg_int(
                cap_dict.get("free_slots", health_dict.get("free_slots", 0)),
                0,
            )
            slots_active = max(0, slots_total - free_slots)
        if slots_total > 0:
            slots_active = min(slots_active, slots_total)

        latency_ms = round(_nonneg_float(health_dict.get("latency_ms"), 0.0), 2)
        state = "online" if bool(health_dict.get("ok", False)) else "offline"

        return {
            "node_id": self.node_id,
            "role": "virtual_plugin",
            "capabilities": self.capabilities(),
            "slots_total": slots_total,
            "slots_active": slots_active,
            "latency_ms": latency_ms,
            "state": state,
        }

    def dispatch(self, op: str, req: Any) -> dict[str, Any]:
        """Forward Armada compile/verify operations to the wrapped `ComputeBackend`."""
        op_norm = str(op or "").strip().lower()
        if op_norm in ("compile", "check-fast", "check_fast"):
            compile_fn = getattr(self.backend, "compile", None)
            if not callable(compile_fn):
                raise ArmadaError(400, "unsupported_op", f"Plugin does not implement compile() for {op!r}.")
            return _serialize_result(compile_fn(req))

        if op_norm in ("verify", "verify-full", "verify_full"):
            verify_fn = getattr(self.backend, "verify", None)
            if not callable(verify_fn):
                raise ArmadaError(400, "unsupported_op", f"Plugin does not implement verify() for {op!r}.")
            return _serialize_result(verify_fn(req))

        raise ArmadaError(
            400,
            "unsupported_op",
            f"VirtualPluginNodeAdapter does not support op {op!r}.",
        )
