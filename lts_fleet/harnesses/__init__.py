"""Tier-1 agent harness adapters, MCP registration, and sanctioned CLI pool dispatch."""
from __future__ import annotations

from .dispatch import (
    CLI_DISPATCH_HARNESSES,
    build_worker_launch_bundle,
    pool_runtime_status,
    start_pool_workers,
    stop_pool_workers,
)
from .registry import (
    MCP_SERVER_NAME,
    TIER1_HARNESSES,
    build_mcp_server_entry,
    detect_installed_harnesses,
    register_all_configured_harnesses,
    register_harness_mcp,
)

__all__ = [
    "CLI_DISPATCH_HARNESSES",
    "MCP_SERVER_NAME",
    "TIER1_HARNESSES",
    "build_mcp_server_entry",
    "build_worker_launch_bundle",
    "detect_installed_harnesses",
    "pool_runtime_status",
    "register_all_configured_harnesses",
    "register_harness_mcp",
    "start_pool_workers",
    "stop_pool_workers",
]
