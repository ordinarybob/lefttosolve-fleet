"""Tier-1 agent harness adapters, MCP registration, and sanctioned CLI pool dispatch."""
from __future__ import annotations

from .dispatch import (
    CLI_DISPATCH_HARNESSES,
    build_overseer_launch_bundle,
    build_worker_launch_bundle,
    overseer_runtime_status,
    pool_runtime_status,
    start_harness_overseer,
    start_pool_workers,
    stop_all_pool_workers,
    stop_harness_overseer,
    stop_pool_workers,
)
from .models import (
    clear_harness_models_cache,
    discover_harness_models,
    resolve_model_efforts,
)
from .registry import (
    CLAUDE_WORKSPACE_ALLOWED_TOOLS,
    CLAUDE_WORKSPACE_DENY_RULES,
    MCP_SERVER_NAME,
    TIER1_HARNESSES,
    build_mcp_server_entry,
    detect_installed_harnesses,
    ensure_claude_workspace_permissions,
    register_all_configured_harnesses,
    register_harness_mcp,
)

__all__ = [
    "CLAUDE_WORKSPACE_ALLOWED_TOOLS",
    "CLAUDE_WORKSPACE_DENY_RULES",
    "CLI_DISPATCH_HARNESSES",
    "MCP_SERVER_NAME",
    "TIER1_HARNESSES",
    "build_mcp_server_entry",
    "build_overseer_launch_bundle",
    "build_worker_launch_bundle",
    "clear_harness_models_cache",
    "detect_installed_harnesses",
    "discover_harness_models",
    "ensure_claude_workspace_permissions",
    "overseer_runtime_status",
    "pool_runtime_status",
    "register_all_configured_harnesses",
    "register_harness_mcp",
    "resolve_model_efforts",
    "start_harness_overseer",
    "start_pool_workers",
    "stop_all_pool_workers",
    "stop_harness_overseer",
    "stop_pool_workers",
]
