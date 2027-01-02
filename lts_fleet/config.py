"""Configuration loader, atomic persistence, and cross-platform toolchain resolution for lts-fleet."""
from __future__ import annotations

import copy
import errno
import json
import math
import os
import re
import secrets
import shlex
import shutil
import stat
import sys
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, BinaryIO

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl

_VALID_WORKER_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_VALID_POOL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_VALID_GH_HANDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}$")
_PLACEHOLDER_HANDLES = {"", "your_github_handle", "your-github-handle", "changeme"}
RESERVED_WORKER_IDS: frozenset[str] = frozenset({"fleet", "overseer", "refresher", "daemon_ctl", "hygiene"})
MAX_WORKERS = 64
SERVER_LEASE_CAP = 10
CONFIG_SCHEMA_VERSION = 2

NON_CLAIM_LOCK_NAMES: frozenset[str] = frozenset(
    {
        "send.lock",
        ".prune.lock",
        ".provision.lock",
        "oma_lake_build.lock",
        "events.jsonl.lock",
        "armada_bus.jsonl.lock",
        "armada.db",
        "armada.db-wal",
        "armada.db-shm",
        "armada.db.lock",
        "systematization_ledger.jsonl.lock",
        "hybrid_state.json.lock",
        "overseer_state.json.lock",
        "rescue.lock",
    }
)


def is_non_claim_lock_name(name: str) -> bool:
    """Return True if a lock filename under `claims/` is an internal non-claim lock."""
    n = str(name or "")
    low = n.lower()
    return (
        n in NON_CLAIM_LOCK_NAMES
        or low in NON_CLAIM_LOCK_NAMES
        or n.startswith(".")
        or n.startswith("oma_lake_build")
        or low.endswith((".guard", ".jsonl.lock", ".json.lock", ".tsv.lock", ".txt.lock", ".log.lock", ".db", ".db-wal", ".db-shm"))
    )


_LEGACY_V1_KEYS: tuple[str, ...] = ("worker_count", "worker_names", "submitter_count")
_PROVIDER_SPEC_RE = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*:[A-Za-z_][A-Za-z0-9_]*$"
)
_VALID_TRANSPORTS: frozenset[str] = frozenset({"local", "ssh", "http"})
VALID_AGGRESSIVENESS: tuple[str, ...] = ("quiet", "balanced", "max")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


def _is_real_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


is_real_int = _is_real_int


def _safe_finite_float(val: Any) -> float | None:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    try:
        fv = float(val)
    except (OverflowError, ValueError, TypeError):
        return None
    if not math.isfinite(fv):
        return None
    return fv


safe_finite_float = _safe_finite_float

DEFAULT_COMPILE_WORKER_PORT: int = 8790
DEFAULT_ARMADA_PORT: int = 8795
MAX_SUBMITTERS: int = MAX_WORKERS
STALE_LOCK_SEC: float = 1800.0
_MIN_PIDLESS_GIT_LOCK_STALE_SEC: float = 600.0
VALID_ARMADA_ROLES: tuple[str, ...] = (
    "standalone",
    "coordinator",
    "solver_host",
    "compute_node",
    "hybrid",
    "virtual_plugin",
)
_VALID_ACCOUNT_GROUP_RE = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,63}$")
OPTIONAL_CONFIG_SECTIONS: frozenset[str] = frozenset({"armada", "node_agent", "cargo_pack"})
REDACTED_SENTINEL: str = "[REDACTED]"
VALID_POOL_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$")
SAFE_PROBLEM_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$")
WIN_RESERVED_DEVICE_NAMES: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)
SENSITIVE_SUBPROCESS_ENV_KEYS: frozenset[str] = frozenset(
    {
        "LTS_WORKER_TOKEN",
        "LTS_NODE_TOKEN",
        "LTS_ADMIN_TOKEN",
        "LTS_ARMADA_ADMIN_TOKEN",
        "LTS_MCP_TOKEN",
        "LTS_TOKEN",
        "LTS_FLEET_ALLOW_PLUGINS",
        "LTS_FLEET_TRUSTED_PLUGIN_ROOTS",
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "GH_CONFIG_DIR",
        "OMA_SSH_KEY",
        "SSH_AUTH_SOCK",
        "SSH_AGENT_PID",
        "SSH_ASKPASS_REQUIRE",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "GCP_API_KEY",
        "AZURE_OPENAI_API_KEY",
        "AZURE_API_KEY",
        "AZURE_CLIENT_SECRET",
        "CLOUDFLARE_API_TOKEN",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AWS_WEB_IDENTITY_TOKEN_FILE",
        "HF_TOKEN",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "KUBECONFIG",
        "DATABASE_URL",
    }
)

_GIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?$")
_URL_USERINFO_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)([^/\s?#\"'<>]+)@")
_X_ACCESS_TOKEN_RE = re.compile(r"(?i)(x-access-token:)[^\s\"'@]+")
_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----|[\s\S]*)"
)
_AUTH_BEARER_RE = re.compile(
    r"(?i)(\"?authorization\"?[ \t]*[:=][ \t]*\"?(?:bearer|token)[ \t]+)([^\s\"',}\]]+)"
)
_BARE_BEARER_RE = re.compile(
    r"(?i)(\bbearer[ \t]+)(?!\[REDACTED\])([A-Za-z0-9._~+/=-]{6,})"
)
_AUTH_BASIC_RE = re.compile(
    r"(?i)(\"?authorization\"?[ \t]*[:=][ \t]*\"?basic[ \t]+)([^\s\"',}\]]+)"
)
_LTS_TOKEN_HEADER_RE = re.compile(
    r"(?i)(\"?(?:X-LTS(?:-Worker|-Node)?-Token|X-API-Key)\"?[ \t]*[:=][ \t]*)(?:\"[^\n\"]*\"|'[^\n']*'|[^\s\"',}\]]+)"
)
_COOKIE_HEADER_RE = re.compile(
    r"(?i)(\"?(?:set-)?cookie\"?[ \t]*[:=][ \t]*)(?:\"[^\n\"]*\"|'[^\n']*'|[^\r\n,}\]]+)"
)
_URL_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:api[_-]?key|apikey|token|access[_-]?token|lease|sig|signature|secret|auth|password|passwd|join[_-]?code)=)([^&#\s\"']+)"
)
_CLI_TOKEN_FLAG_RE = re.compile(
    r"(?i)(\"?--(?:token|api[-_]?key|password|secret|access[-_]?token|join[-_]?code)\"?(?:=|[ \t]*,[ \t]*|[ \t]+))(?:\"[^\n\"]*\"|'[^\n']*'|[^\s\"',}\]]+)"
)
_ENV_ASSIGN_SECRET_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])((?:GITHUB_TOKEN|GH_TOKEN|HF_TOKEN|LTS_[A-Z0-9_]*TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|GOOGLE_API_KEY|AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|[A-Z][A-Z0-9_]*(?:_TOKEN|_SECRET|_API_KEY|_PASSWORD|_PASSWD|_PASSPHRASE))[ \t]*=[ \t]*)(?:\"[^\n\"]*\"|'[^\n']*'|[^\s\"'&,;}\]]+)"
)
_TEXT_SECRET_TOKEN_RE = re.compile(
    r"(?:(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{20,}|AIza[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|hf_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}|ya29\.[A-Za-z0-9._-]{20,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})|(?<![A-Za-z0-9-])sk-[A-Za-z0-9_-]{16,})"
)
_WIN_USERS_PATH_RE = re.compile(r"(?i)([A-Za-z]:[/\\]Users[/\\])([^/\\\s\"'<>:;,]+)")
_POSIX_HOME_PATH_RE = re.compile(r"(/(?:home|Users)/)([^/\s\"'<>:;,]+)")
_BRACE_QUANT_RE = re.compile(r"\{(?:\d+(?:,\d*)?|,\d+)\}")
_MAX_SAFE_REGEX_LEN: int = 500
_MAX_BOUNDED_QUANT_REPEAT: int = 200
_MAX_WILDCARD_REPEATS_PER_BRANCH: int = 2
_BROAD_ESCAPE_ATOMS: frozenset[str] = frozenset({"s", "S", "w", "W", "d", "D"})
_LEGACY_CUT_TOP_KEYS: tuple[str, ...] = ()
_LEGACY_CUT_POOL_KEYS: tuple[str, ...] = ("daily_budget_usd", "max_attempt_minutes")
_LEGACY_CUT_RESOURCE_KEYS: tuple[str, ...] = ("rss_cap_mb", "verify_rss_cap_mb")
_LEGACY_CUT_HYGIENE_KEYS: tuple[str, ...] = ("orphan_guard_enforce", "max_worker_rss_mb")
_LEGACY_CUT_OVERSEER_KEYS: tuple[str, ...] = ("north_star_metric", "ci_memory_ceiling_mb")
_MAX_SKIP_REASON_PATTERNS: int = 64
_MAX_SKIP_REASON_PATTERN_LEN: int = 512
_DEFAULT_TOOL_NAMES: dict[str, str] = {"git_bin": "git", "gh_bin": "gh", "curl_bin": "curl"}
_ORIG_SHUTIL_WHICH = shutil.which
_SECRET_MAPPING_KEY_RE = re.compile(
    r"(?i)(?:token|secret|password|passwd|passphrase|api[_-]?key|apikey|auth[_-]?header|authorization|cookie|credential|private[_-]?key|access[_-]?key)"
)
_BLOCKED_METADATA_HOSTS: frozenset[str] = frozenset(
    {"metadata.google.internal", "metadata.goog", "instance-data", "fd00:ec2::254"}
)
_SENSITIVE_ENV_KEY_RE = re.compile(
    r"(?i)(?:_TOKEN$|_SECRET$|_API_KEY$|_PASSWORD$|_PASSWD$|_PASSPHRASE$|^GIT_CONFIG_(?:KEY|VALUE|COUNT|PARAMETERS|GLOBAL|SYSTEM)|^LTS_(?:ADMIN|WORKER|NODE|ARMADA_ADMIN|MCP)_TOKEN(?:_|$))"
)
_SENSITIVE_SUBPROCESS_ENV_KEYS_UPPER: frozenset[str] = frozenset(
    k.upper() for k in SENSITIVE_SUBPROCESS_ENV_KEYS
)

VALID_HARNESSES: tuple[str, ...] = (
    "antigravity",
    "claude-code",
    "codex",
    "gemini-cli",
    "grok-build",
    "generic-mcp",
)
VALID_POOL_TIERS: tuple[str, ...] = (
    "any",
    "roots_and_leaves",
    "deep_and_rescue",
    "rescue_only",
)
VALID_QUOTA_POLICIES: tuple[str, ...] = (
    "cooldown_and_shift",
    "pause_pool",
)
VALID_POOL_EFFORTS: tuple[str, ...] = (
    "default",
    "low",
    "medium",
    "high",
    "xhigh",
    "max",
    "ultra",
    "persistent",
)

CI_MEMORY_CEILING_MB: int = 16384
DEFAULT_MAX_PROOF_BYTES: int = 1894400
DEFAULT_MAX_NON_PROOF_BYTES: int = 524288

DEFAULT_POOL: dict[str, Any] = {
    "name": "default",
    "harness": "antigravity",
    "model": "default",
    "effort": "default",
    "workers": 4,
    "tier": "any",
    "on_quota_hit": "cooldown_and_shift",
    "node_affinity": "any",
    "account_group": "",
}

CONFIG_FIELD_BOUNDS: dict[str, dict[str, dict[str, Any]]] = {
    "resources": {
        "max_concurrent_compiles": {"type": "int", "min": 1, "max": 64, "allow_auto": True, "default": "auto"},
        "lean_threads": {"type": "int", "min": 1, "max": 64, "allow_auto": True, "default": "auto"},
        "lean_memory_mb": {"type": "int", "min": 2048, "max": 262144, "allow_auto": True, "default": "auto"},
        "ram_reserve_gb": {"type": "num", "min": 1.0, "max": 512.0, "allow_auto": True, "default": "auto"},
        "max_commit_pct": {"type": "num", "min": 50.0, "max": 99.0, "default": 87.0},
        "compile_timeout_sec": {"type": "num", "min": 30.0, "max": 7200.0, "default": 600},
        "slot_wait_timeout_sec": {"type": "num", "min": 10.0, "max": 7200.0, "default": 900},
        "poll_interval_sec": {"type": "num", "min": 0.1, "max": 60.0, "default": 2.0},
    },
    "submission": {
        "mode": {"type": "enum", "choices": ("site", "pr"), "default": "site"},
        "submitters": {"type": "int", "min": 1, "max": MAX_SUBMITTERS, "allow_auto": True, "default": "auto"},
        "flush_min_files": {"type": "int", "min": 1, "max": 100, "default": 5},
        "flush_idle_sec": {"type": "int", "min": 5, "max": 3600, "default": 90},
        "send_watchdog_sec": {"type": "int", "min": 30, "max": 3600, "default": 300},
        "ssh_key_path": {"type": "str", "default": "", "allow_none": True},
        "oma_sandbox": {"type": "enum", "choices": ("auto", "on", "off"), "default": "auto"},
        "fork_sync_enabled": {"type": "bool", "default": True},
    },
    "discovery": {
        "refresh_interval_sec": {"type": "int", "min": 10, "max": 86400, "default": 480},
        "max_depth": {"type": "int", "min": 0, "max": 10, "default": 3},
        "block_depth_gte": {"type": "int", "min": 1, "max": 20, "default": 4},
        "statement_auditor": {"type": "bool", "default": True},
        "allow_reported_solved_elsewhere": {"type": "bool", "default": False},
        "exclude_keywords": {"type": "str_list", "default": []},
    },
    "hygiene": {
        "enabled": {"type": "bool", "default": True},
        "interval_sec": {"type": "num", "min": 5.0, "max": 3600.0, "default": 60},
        "race_check_interval_sec": {"type": "num", "min": 10.0, "max": 3600.0, "default": 90},
        "spot_check_interval_sec": {"type": "num", "min": 10.0, "max": 3600.0, "default": 120},
        "auto_nudge_races": {"type": "bool", "default": True},
        "auto_nudge_soundness": {"type": "bool", "default": True},
        "orphan_guard_enabled": {"type": "bool", "default": True},
        "scratch_prune_hours": {"type": "num", "min": 0.1, "max": 720.0, "default": 24},
        "artifact_prune_hours": {"type": "num", "min": 0.1, "max": 720.0, "default": 48},
    },
    "overseer": {
        "per_harness": {"type": "bool", "default": True},
        "review_interval_minutes": {"type": "num", "min": 1.0, "max": 1440.0, "default": 15},
        "claim_warn_minutes": {"type": "num", "min": 1.0, "max": 1440.0, "default": 20},
        "claim_stale_minutes": {"type": "num", "min": 5.0, "max": 10080.0, "default": 60},
        "idle_warn_minutes": {"type": "num", "min": 1.0, "max": 1440.0, "default": 10},
        "max_proof_bytes": {"type": "int", "min": 1024, "max": 16777216, "default": DEFAULT_MAX_PROOF_BYTES},
        "backlog_warn_count": {"type": "int", "min": 1, "max": 1000, "default": 15},
        "backlog_warn_oldest_min": {"type": "num", "min": 1.0, "max": 1440.0, "default": 20},
        "asymmetry_harvest_ratio": {"type": "num", "min": 1.0, "min_exclusive": True, "max": 100.0, "default": 2.0},
        "repeat_nudge_threshold": {"type": "int", "min": 2, "max": 100, "default": 2},
        "step_back_every_n_solves": {"type": "int", "min": 0, "max": 10000, "default": 20},
        "max_meta_write_ratio": {"type": "num", "min": 0.0, "min_exclusive": True, "max": 1.0, "default": 0.70},
        "max_rerun_series": {"type": "int", "min": 2, "max": 100, "default": 4},
        "cross_window_retry_threshold": {"type": "int", "min": 2, "max": 100, "default": 6},
        "milestone_stall_minutes": {"type": "num", "min": 10.0, "max": 10080.0, "default": 90.0},
    },
    "pools": {
        "workers": {"type": "int", "min": 1, "max": MAX_WORKERS, "default": 1},
    },
    "armada": {
        "enabled": {"type": "bool", "default": False},
        "role": {"type": "enum", "choices": VALID_ARMADA_ROLES, "default": "standalone"},
        "coordinator_url": {"type": "str", "default": ""},
        "node_id": {"type": "str", "default": "local"},
        "token_env": {"type": "str", "default": "LTS_NODE_TOKEN"},
        "token_file": {"type": "str", "default": ""},
        "listen_host": {"type": "str", "default": "127.0.0.1"},
        "listen_port": {"type": "int", "min": 1024, "max": 65535, "default": DEFAULT_ARMADA_PORT},
        "allow_insecure_http": {"type": "bool", "default": False},
        "grace_disconnect_sec": {"type": "int", "min": 5, "max": 600, "default": 60},
        "heartbeat_interval_sec": {"type": "int", "min": 2, "max": 300, "default": 15},
        "claim_lease_sec": {"type": "int", "min": 30, "max": 3600, "default": 120},
        "shared_prefix_packets": {"type": "bool", "default": True},
    },
    "node_agent": {
        "tmpfs_enabled": {"type": "bool", "default": True},
        "tmpfs_min_free_gb": {"type": "num", "min": 0.5, "max": 1024.0, "default": 8.0},
        "enable_exec_search": {"type": "bool", "default": False},
        "exec_search_max_ram_mb": {"type": "int", "min": 512, "max": 262144, "default": 16384},
        "exec_search_max_sec": {"type": "int", "min": 5, "max": 3600, "default": 300},
        "lsp_pool_size": {"type": "int", "min": 0, "max": 8, "default": 0},
        "lsp_min_free_gb": {"type": "num", "min": 1.0, "max": 1024.0, "default": 16.0},
    },
    "cargo_pack": {
        "auto_update": {"type": "bool", "default": False},
        "check_interval_hours": {"type": "int", "min": 1, "max": 168, "default": 6},
        "share_prompt_enabled": {"type": "bool", "default": True},
        "share_prompt_min_items": {"type": "int", "min": 1, "max": 50, "default": 3},
    },
}


def derive_rss_cap_mb(
    lean_memory_mb: int,
    *,
    verify: bool = False,
    total_ram_mb: int | float | None = None,
) -> int:
    """Derive the process RSS cap (MiB) from `lean_memory_mb`, optionally capped against host RAM."""
    mem_max = int(CONFIG_FIELD_BOUNDS["resources"]["lean_memory_mb"]["max"])
    if verify:
        cap = min(max(int(lean_memory_mb) + 2048, CI_MEMORY_CEILING_MB), mem_max + 2048)
    else:
        cap = min(max(int(lean_memory_mb) + 1024, 4096), mem_max + 1024)
    host_mb = _safe_finite_float(total_ram_mb)
    if host_mb is not None and host_mb > 0.0:
        host_cap = max(4096, int(host_mb * 0.90))
        if verify and cap > host_cap:
            print(
                f"[config] Note: clamping verify RSS cap from {cap} MiB to {host_cap} MiB "
                f"(host RAM {int(host_mb)} MiB < CI ceiling {CI_MEMORY_CEILING_MB} MiB).",
                file=sys.stderr,
                flush=True,
            )
        cap = min(cap, host_cap)
    return cap


def _defaults_from_bounds(section: str) -> dict[str, Any]:
    return {k: copy.deepcopy(spec["default"]) for k, spec in CONFIG_FIELD_BOUNDS[section].items()}


DEFAULT_CONFIG: dict[str, Any] = {
    "schema_version": CONFIG_SCHEMA_VERSION,
    "github_handle": "",
    "workspace_dir": ".",
    "aggressiveness": "balanced",  # quiet | balanced | max
    "pools": [copy.deepcopy(DEFAULT_POOL)],
    "resources": _defaults_from_bounds("resources"),
    "submission": _defaults_from_bounds("submission"),
    "discovery": _defaults_from_bounds("discovery"),
    "hygiene": _defaults_from_bounds("hygiene"),
    "armada": _defaults_from_bounds("armada"),
    "node_agent": _defaults_from_bounds("node_agent"),
    "cargo_pack": _defaults_from_bounds("cargo_pack"),
    "overseer": {
        **_defaults_from_bounds("overseer"),
        "models": {},
        "efforts": {},
        "critic_models": {},
        "critic_efforts": {},
        "transient_skip_reason_patterns": [],
        "external_blocker": {
            "probe_cmd": "",
            "watch_files": [],
            "max_blocked_hours_before_recheck": 4.0,
            "probe_interval_sec": 300.0,
        },
        "nudge_command_argv": [],
    },
    "backend": {
        "provider": "local",  # local | ssh | http | hybrid | package.module:ClassName
        "fallback_local": True,
        "nodes": [
            {
                "id": "local",
                "transport": "local",
                "tags": ["default"],
            }
        ],
        "options": {},
    },
    "tools": {
        "elan_home": "",
        "git_bin": "git",
        "gh_bin": "gh",
        "curl_bin": "curl",
        "bash_bin": "",
    },
}


def reject_json_constant(token: str) -> Any:
    """Reject non-finite JSON constants (`NaN`, `Infinity`, `-Infinity`)."""
    raise ValueError(f"Non-finite JSON constant not allowed: {token!r}")


_reject_json_constant = reject_json_constant


_IO_REPARSE_TAG_MOUNT_POINT: int = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)
_IO_REPARSE_TAG_SYMLINK: int = getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0xA000000C)
_IS_REAL_DARWIN: bool = sys.platform == "darwin"
_MACOS_SYSTEM_LINK_PREFIXES: frozenset[str] = frozenset({"/var", "/tmp", "/etc"})
_STATIC_GIT_LOCK_RELS: tuple[str, ...] = (
    "index.lock",
    "HEAD.lock",
    "shallow.lock",
    "packed-refs.lock",
    "packed-refs.new",
    "config.lock",
    "info/sparse-checkout.lock",
    "info/exclude.lock",
)
_SHARED_GIT_LOCK_RELS: tuple[str, ...] = (
    "shallow.lock",
    "packed-refs.lock",
    "packed-refs.new",
    "config.lock",
    "info/exclude.lock",
)
_WORKTREE_GIT_LOCK_RELS: tuple[str, ...] = (
    "index.lock",
    "HEAD.lock",
    "info/sparse-checkout.lock",
)


def _is_missing_path_oserror(exc: OSError) -> bool:
    if sys.platform == "win32":
        winerr = getattr(exc, "winerror", None)
        if winerr in (2, 3, 123, 161, 267):
            return True
        if winerr is not None:
            return False
    return isinstance(exc, (FileNotFoundError, NotADirectoryError)) or exc.errno in (
        errno.ENOENT,
        errno.ENOTDIR,
        errno.EINVAL,
    )


def _win32_extended_path(path: Path) -> str:
    raw = os.fspath(path)
    if os.name != "nt":
        return raw
    if raw.startswith("\\\\?\\"):
        return raw
    abs_p = os.path.abspath(raw)
    if abs_p.startswith("\\\\?\\"):
        return abs_p
    if abs_p.startswith("\\\\"):
        return "\\\\?\\UNC\\" + abs_p[2:]
    return "\\\\?\\" + abs_p


def _win32_get_file_attributes_reparse(path: Path) -> bool | None:
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        ext_path = _win32_extended_path(path)
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)

        class _WIN32_FIND_DATAW(ctypes.Structure):
            _fields_ = [
                ("dwFileAttributes", wintypes.DWORD),
                ("ftCreationTime", wintypes.FILETIME),
                ("ftLastAccessTime", wintypes.FILETIME),
                ("ftLastWriteTime", wintypes.FILETIME),
                ("nFileSizeHigh", wintypes.DWORD),
                ("nFileSizeLow", wintypes.DWORD),
                ("dwReserved0", wintypes.DWORD),
                ("dwReserved1", wintypes.DWORD),
                ("cFileName", wintypes.WCHAR * 260),
                ("cAlternateFileName", wintypes.WCHAR * 14),
            ]

        find_first = kernel32.FindFirstFileW
        find_first.argtypes = (wintypes.LPCWSTR, ctypes.POINTER(_WIN32_FIND_DATAW))
        find_first.restype = wintypes.HANDLE
        find_close = kernel32.FindClose
        find_close.argtypes = (wintypes.HANDLE,)
        find_close.restype = wintypes.BOOL
        invalid_handle = ctypes.c_void_p(-1).value

        fdata = _WIN32_FIND_DATAW()
        hfind = find_first(ext_path, ctypes.byref(fdata))
        if hfind and int(hfind) != invalid_handle:
            try:
                attrs = int(fdata.dwFileAttributes)
                if not (attrs & reparse_flag):
                    return False
                tag = int(fdata.dwReserved0)
                if tag != 0:
                    return tag in (_IO_REPARSE_TAG_MOUNT_POINT, _IO_REPARSE_TAG_SYMLINK)
                return True
            finally:
                find_close(hfind)
        else:
            last_err = int(ctypes.get_last_error())
            if last_err in (2, 3, 123, 161, 267):
                return False

        get_attrs = kernel32.GetFileAttributesW
        get_attrs.argtypes = (wintypes.LPCWSTR,)
        get_attrs.restype = wintypes.DWORD
        attrs = int(get_attrs(ext_path))
        if attrs == 0xFFFFFFFF:
            last_err = int(ctypes.get_last_error())
            if last_err in (2, 3, 123, 161, 267):
                return False
            return None
        return bool(attrs & reparse_flag)
    except (OSError, AttributeError, ValueError, TypeError, ImportError):
        return None


def _handle_link_stat_error(path: Path, exc: OSError) -> bool:
    is_missing = _is_missing_path_oserror(exc)
    if sys.platform == "win32":
        need_win_probe = not is_missing
        if not need_win_probe:
            try:
                need_win_probe = len(os.path.abspath(os.fspath(path))) >= 248
            except (OSError, ValueError):
                need_win_probe = False
        if need_win_probe:
            win_res = _win32_get_file_attributes_reparse(path)
            if win_res is not None:
                return win_res
    if is_missing:
        return False
    return True


def is_link_or_junction(path: Path) -> bool:
    """Return True if `path` is a symlink or Windows NTFS junction (ignoring cloud/AppExec tags)."""
    p = path if isinstance(path, Path) else Path(path)
    if sys.platform == "win32":
        try:
            st = os.lstat(p)
        except OSError as exc:
            return _handle_link_stat_error(p, exc)
        if stat.S_ISLNK(st.st_mode):
            return True
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        attrs = getattr(st, "st_file_attributes", 0)
        if not (attrs & reparse_flag):
            return False
        tag = getattr(st, "st_reparse_tag", None)
        if tag is not None:
            return int(tag) in (_IO_REPARSE_TAG_MOUNT_POINT, _IO_REPARSE_TAG_SYMLINK)
        win_res = _win32_get_file_attributes_reparse(p)
        return True if win_res is None else win_res
    try:
        if p.is_symlink():
            return True
    except OSError as exc:
        return _handle_link_stat_error(p, exc)
    isj = getattr(os.path, "isjunction", None)
    if callable(isj):
        try:
            if isj(p):
                return True
        except OSError as exc:
            return _handle_link_stat_error(p, exc)
    return False


def _manual_which_in_dirs(cmd: str, dirs: list[str]) -> str | None:
    pathext_raw = os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD")
    exts = [e for e in pathext_raw.split(os.pathsep) if e]
    cmd_lower = cmd.lower()
    if any(cmd_lower.endswith(ext.lower()) for ext in exts):
        names = [cmd]
    else:
        names = [cmd + ext for ext in exts] + [cmd]
    for raw_dir in dirs:
        d = raw_dir.strip()
        if d.startswith('"') and d.endswith('"') and len(d) >= 2:
            d = d[1:-1]
        if not d or not os.path.isdir(d):
            continue
        for nm in names:
            cand = os.path.join(d, nm)
            if os.path.isfile(cand):
                return cand
    return None


def which_no_cwd(
    cmd: str,
    path: str | None = None,
    *,
    _which_fn: Callable[..., str | None] | None = None,
) -> str | None:
    """Resolve an executable via `shutil.which` without implicit CWD lookup on Windows."""
    fn = shutil.which if _which_fn is None else _which_fn
    if sys.platform != "win32":
        return fn(cmd) if path is None else fn(cmd, path=path)
    if not cmd:
        return None

    raw_path = os.environ.get("PATH", "") if path is None else path
    safe_entries: list[str] = []
    allowed_dirs: set[str] = set()
    for entry in raw_path.split(os.pathsep):
        stripped = entry.strip()
        if stripped.startswith('"') and stripped.endswith('"') and len(stripped) >= 2:
            stripped = stripped[1:-1].strip()
        if not stripped or os.path.normpath(stripped) == ".":
            continue
        safe_entries.append(stripped)
        try:
            allowed_dirs.add(os.path.normcase(os.path.abspath(stripped)))
        except (OSError, ValueError):
            continue

    safe_path = os.pathsep.join(safe_entries)
    result = fn(cmd, path=safe_path)
    if not result:
        return None
    has_sep = Path(cmd).is_absolute() or (os.sep in cmd) or ("/" in cmd)
    if has_sep:
        return result
    try:
        res_parent = os.path.normcase(os.path.abspath(str(Path(result).parent)))
        cwd_norm = os.path.normcase(os.path.abspath(os.getcwd()))
    except (OSError, ValueError):
        return result
    if res_parent == cwd_norm and cwd_norm not in allowed_dirs:
        return _manual_which_in_dirs(cmd, safe_entries)
    return result


safe_which_no_cwd = which_no_cwd


def _is_macos_system_link(path: Path) -> bool:
    return (sys.platform == "darwin" or _IS_REAL_DARWIN) and str(path) in _MACOS_SYSTEM_LINK_PREFIXES


def _expand_path_str(raw: str) -> str:
    return os.path.expandvars(raw)


def _is_windows_exe_path(path_or_name: str | Path) -> bool:
    return str(path_or_name).strip().lower().endswith(".exe")


def is_wsl_bash_path(path: str | Path) -> bool:
    """Return True if `path` refers to Windows' WSL bash launcher (`System32`/`SysWOW64`/`Sysnative`/`WindowsApps`)."""
    low = str(path or "").replace("/", "\\").lower().strip()
    if not low:
        return False
    if re.search(r"(?:^|\\)(?:system32|syswow64|sysnative)\\bash\.exe$", low):
        return True
    if "\\windowsapps\\" in low and low.endswith("\\bash.exe"):
        return True
    return False


_is_wsl_bash_path = is_wsl_bash_path


def is_safe_ssh_key_path(raw_path: str | Path) -> tuple[bool, str]:
    """Validate an SSH key path before any `stat()` or `resolve()` call.

    Rejects empty values, control characters, UNC/network paths, and symlinks or NTFS junctions
    on the key path and its parent directories. Returns `(ok, reason)`.
    """
    if raw_path is None:
        return False, "SSH key path is empty."
    raw_s = os.fspath(raw_path) if isinstance(raw_path, os.PathLike) else str(raw_path)
    if _CONTROL_CHAR_RE.search(raw_s) or "\x00" in raw_s:
        return False, "SSH key path contains invalid control characters."
    raw_s = raw_s.strip()
    if not raw_s:
        return False, "SSH key path is empty."
    if is_unc_or_network_path(raw_s):
        return False, "SSH key path must not be a UNC or network path."

    expanded = _expand_path_str(raw_s)
    if _CONTROL_CHAR_RE.search(expanded) or "\x00" in expanded:
        return False, "Expanded SSH key path contains invalid control characters."
    if is_unc_or_network_path(expanded):
        return False, "SSH key path must not expand to a UNC or network path."

    p = Path(expanded).expanduser()
    if is_unc_or_network_path(p):
        return False, "SSH key path must not expand to a UNC or network path."

    if p.is_absolute():
        parts = p.parts
        if not parts:
            return False, "SSH key path is empty."
        cur = Path(parts[0])
        rest = parts[1:]
    else:
        base_abs = Path(os.path.abspath("."))
        bparts = base_abs.parts
        if not bparts:
            return False, "Unable to determine current directory for SSH key path."
        cur = Path(bparts[0])
        for part in bparts[1:]:
            cur = cur / part
            if not _is_macos_system_link(cur) and is_link_or_junction(cur):
                return False, f"SSH key parent directory must not be a symlink or junction: {cur}"
        rest = p.parts

    total = len(rest)
    for idx, part in enumerate(rest):
        if part in ("", "."):
            continue
        cur = cur / part
        if part == "..":
            continue
        if not _is_macos_system_link(cur) and is_link_or_junction(cur):
            if idx == total - 1:
                return False, f"SSH key path must not be a symlink or junction: {cur}"
            return False, f"SSH key parent directory must not be a symlink or junction: {cur}"
    return True, ""


def _path_has_link_component(path: Path, *, allow_macos_system: bool = True) -> bool:
    """Return True if any non-trivial component of `path` is a symlink or NTFS junction."""
    parts = path.parts
    if not parts:
        return False
    cur = Path(parts[0])
    if not (allow_macos_system and _is_macos_system_link(cur)) and is_link_or_junction(cur):
        return True
    for part in parts[1:]:
        if part in ("", ".", ".."):
            cur = cur / part
            continue
        cur = cur / part
        if allow_macos_system and _is_macos_system_link(cur):
            continue
        if is_link_or_junction(cur):
            return True
    return False


def _resolve_git_dir_target_confined(
    base_dir: Path,
    raw_target: str,
    *,
    bound_res: Path | None,
) -> Path | None:
    if not raw_target or "\x00" in raw_target or _CONTROL_CHAR_RE.search(raw_target):
        return None
    if is_unc_or_network_path(raw_target):
        return None
    target_p = Path(raw_target)
    if target_p.is_absolute():
        if _path_has_link_component(target_p):
            return None
        cand = target_p
    else:
        cur = base_dir
        for part in target_p.parts:
            cur = cur / part
            if part not in ("", ".", "..") and is_link_or_junction(cur):
                return None
        cand = base_dir / target_p
    if is_link_or_junction(cand):
        return None
    try:
        resolved = cand.resolve()
    except (OSError, RuntimeError):
        return None
    if bound_res is not None:
        if not resolved.is_relative_to(bound_res):
            return None
        walk = bound_res
        for part in resolved.relative_to(bound_res).parts:
            walk = walk / part
            if is_link_or_junction(walk):
                return None
    return resolved if resolved.is_dir() else None


def _win_expand_short_names(path_s: str) -> str:
    """Expand Windows 8.3 short path segments without resolving symlinks or NTFS junctions."""
    if sys.platform != "win32" or not path_s or "~" not in path_s:
        return path_s
    try:
        import ctypes

        k32 = ctypes.windll.kernel32
        buf = ctypes.create_unicode_buffer(32768)
        tail: list[str] = []
        cur = path_s
        while cur:
            n = k32.GetLongPathNameW(_win32_extended_path(cur), buf, len(buf))
            if 0 < n < len(buf):
                exp = buf.value
                if exp.startswith("\\\\?\\UNC\\"):
                    exp = "\\\\" + exp[8:]
                elif exp.startswith("\\\\?\\"):
                    exp = exp[4:]
                return os.path.join(exp, *reversed(tail)) if tail else exp
            parent, leaf = os.path.split(cur)
            if not parent or parent == cur:
                break
            if leaf:
                tail.append(leaf)
            cur = parent
    except (OSError, AttributeError, ValueError):
        pass
    return path_s


def resolve_git_dir_confined(
    repo_dir: Path,
    *,
    boundary_root: Path | None = None,
) -> Path | None:
    """Resolve `.git` directory (handling linked worktree `gitdir:` files) with link/UNC/boundary guards."""
    raw_repo = os.fspath(repo_dir) if isinstance(repo_dir, os.PathLike) else str(repo_dir)
    if not raw_repo or "\x00" in raw_repo or is_unc_or_network_path(raw_repo):
        return None
    rdir = Path(raw_repo)

    bound_res: Path | None = None
    if boundary_root is not None:
        raw_bound = os.fspath(boundary_root) if isinstance(boundary_root, os.PathLike) else str(boundary_root)
        if not raw_bound or "\x00" in raw_bound or is_unc_or_network_path(raw_bound):
            return None
        bpath = Path(raw_bound)
        if is_link_or_junction(bpath):
            return None
        if not rdir.is_absolute() and (rdir.drive or rdir.root):
            return None
        b_abs_str = _win_expand_short_names(os.path.abspath(raw_bound))
        b_abs = Path(b_abs_str)
        r_unnorm = rdir if rdir.is_absolute() else (b_abs / rdir)
        r_abs_str = _win_expand_short_names(os.path.abspath(os.fspath(r_unnorm)))
        b_norm = os.path.normcase(b_abs_str)
        r_norm = os.path.normcase(r_abs_str)
        try:
            common = os.path.commonpath([b_norm, r_norm])
        except ValueError:
            return None
        if common != b_norm:
            return None
        try:
            rel_str = os.path.relpath(r_abs_str, b_abs_str)
        except ValueError:
            return None
        if rel_str == ".." or rel_str.startswith(".." + os.sep):
            return None
        if is_link_or_junction(b_abs):
            return None
        if rel_str != ".":
            walk_lex = b_abs
            for part in Path(rel_str).parts:
                if part in ("", "."):
                    continue
                walk_lex = walk_lex / part
                if is_link_or_junction(walk_lex):
                    return None
        if ".." in r_unnorm.parts and r_unnorm.parts:
            cur = Path(r_unnorm.parts[0])
            for part in r_unnorm.parts[1:]:
                cur = cur / part
                if part in ("", ".", ".."):
                    continue
                cur_norm = os.path.normcase(_win_expand_short_names(os.path.normpath(str(cur))))
                try:
                    in_b = os.path.commonpath([b_norm, cur_norm]) == b_norm
                except ValueError:
                    in_b = False
                if in_b and is_link_or_junction(cur):
                    return None
        if is_link_or_junction(r_unnorm):
            return None
        try:
            bound_res = bpath.resolve()
            rdir_res = r_unnorm.resolve()
        except (OSError, RuntimeError):
            return None
        if not rdir_res.is_relative_to(bound_res):
            return None
        walk = bound_res
        for part in rdir_res.relative_to(bound_res).parts:
            walk = walk / part
            if is_link_or_junction(walk):
                return None
    else:
        if is_link_or_junction(rdir):
            return None
        rdir_res = rdir

    dot_git = rdir_res / ".git"
    if is_link_or_junction(dot_git):
        return None
    if dot_git.is_dir():
        try:
            gdir = dot_git.resolve()
        except (OSError, RuntimeError):
            return None
        if bound_res is not None and not gdir.is_relative_to(bound_res):
            return None
        return gdir
    if dot_git.is_file():
        try:
            st = os.lstat(dot_git)
            if not stat.S_ISREG(st.st_mode) or st.st_size > 8192:
                return None
            content = dot_git.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        lines = content.splitlines()
        if not lines:
            return None
        first = lines[0].strip()
        if not first.lower().startswith("gitdir:"):
            return None
        raw_gd = first.split(":", 1)[1].strip()
        return _resolve_git_dir_target_confined(rdir_res, raw_gd, bound_res=bound_res)
    return None


def _resolve_git_common_dir_confined(
    git_dir: Path,
    *,
    boundary_root: Path | None = None,
) -> Path | None:
    bound_res: Path | None = None
    if boundary_root is not None:
        raw_bound = os.fspath(boundary_root) if isinstance(boundary_root, os.PathLike) else str(boundary_root)
        if not raw_bound or "\x00" in raw_bound or is_unc_or_network_path(raw_bound):
            return None
        bpath = Path(raw_bound)
        if is_link_or_junction(bpath):
            return None
        try:
            bound_res = bpath.resolve()
        except (OSError, RuntimeError):
            return None
    commondir_file = git_dir / "commondir"
    if is_link_or_junction(commondir_file) or not commondir_file.is_file():
        return git_dir
    try:
        st = os.lstat(commondir_file)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 8192:
            return None
        raw_cd = commondir_file.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None
    if not raw_cd:
        return git_dir
    return _resolve_git_dir_target_confined(git_dir, raw_cd, bound_res=bound_res)


def _walk_lock_files_nofollow(root: Path, *, max_depth: int = 8) -> list[Path]:
    """Iteratively collect `*.lock` regular files under `root` without following symlinks or junctions."""
    found: list[Path] = []
    if is_link_or_junction(root) or not root.is_dir():
        return found
    stack: list[tuple[Path, int]] = [(root, 0)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            continue
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    ep = Path(entry.path)
                    if is_link_or_junction(ep):
                        continue
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            stack.append((ep, depth + 1))
                        elif entry.name.endswith(".lock") and entry.is_file(follow_symlinks=False):
                            found.append(ep)
                    except OSError:
                        continue
        except OSError:
            continue
    return found


def _collect_confined_git_lock_files(
    base_dir: Path,
    *,
    static_rels: tuple[str, ...],
    include_ref_trees: bool,
    bound_res: Path | None,
) -> list[Path]:
    try:
        base_res = base_dir.resolve()
    except (OSError, RuntimeError):
        return []
    candidates: list[Path] = []
    seen: set[Path] = set()

    def _add_if_confined(cand: Path) -> None:
        if is_link_or_junction(cand):
            return
        try:
            rel_parts = cand.relative_to(base_dir).parts
        except ValueError:
            return
        cur = base_dir
        for part in rel_parts:
            cur = cur / part
            if is_link_or_junction(cur):
                return
        try:
            res = cand.resolve()
        except (OSError, RuntimeError):
            return
        if not res.is_relative_to(base_res):
            return
        if bound_res is not None and not res.is_relative_to(bound_res):
            return
        if res in seen:
            return
        try:
            st = os.lstat(cand)
        except OSError:
            return
        if not stat.S_ISREG(st.st_mode):
            return
        seen.add(res)
        candidates.append(cand)

    for rel in static_rels:
        _add_if_confined(base_dir / rel)

    if include_ref_trees:
        for tree_rel in ("refs/remotes/upstream", "refs/oma"):
            tree_dir = base_dir / tree_rel
            if not is_link_or_junction(tree_dir) and tree_dir.is_dir():
                for lf in _walk_lock_files_nofollow(tree_dir):
                    _add_if_confined(lf)
    return candidates


def clean_stale_git_locks(
    repo_dir: Path,
    *,
    boundary_root: Path | None = None,
    stale_sec: float = STALE_LOCK_SEC,
    seen_resolved: set[Path] | None = None,
    include_common_dir: bool = False,
) -> list[str]:
    """Remove stale Git lock files strictly under `repo_dir`'s confined git dir (no sibling worktrees)."""
    eff_stale = _safe_finite_float(stale_sec)
    if eff_stale is None or eff_stale < 0.0:
        eff_stale = STALE_LOCK_SEC
    pidless_stale = max(eff_stale, _MIN_PIDLESS_GIT_LOCK_STALE_SEC)
    gdir = resolve_git_dir_confined(repo_dir, boundary_root=boundary_root)
    if gdir is None:
        return []
    bound_res: Path | None = None
    if boundary_root is not None:
        if is_unc_or_network_path(boundary_root) or is_link_or_junction(boundary_root):
            return []
        try:
            bound_res = boundary_root.resolve()
        except (OSError, RuntimeError):
            return []
    cdir = _resolve_git_common_dir_confined(gdir, boundary_root=boundary_root)

    from .resources import lock_owner_is_alive, pid_is_alive

    targets: list[tuple[Path, tuple[str, ...], bool]] = []
    if cdir is not None and cdir != gdir:
        targets.append((gdir, _WORKTREE_GIT_LOCK_RELS, False))
        if include_common_dir:
            targets.append((cdir, _SHARED_GIT_LOCK_RELS, True))
    else:
        targets.append((gdir, _STATIC_GIT_LOCK_RELS, include_common_dir))

    now = time.time()
    cleaned: list[str] = []
    shared_seen = seen_resolved if seen_resolved is not None else set()
    for base_dir, rels, include_trees in targets:
        try:
            base_res = base_dir.resolve()
        except (OSError, RuntimeError):
            continue
        packed_refs_lock_seen = (base_dir / "packed-refs.lock").exists() or is_link_or_junction(
            base_dir / "packed-refs.lock"
        )
        for lf in _collect_confined_git_lock_files(
            base_dir,
            static_rels=rels,
            include_ref_trees=include_trees,
            bound_res=bound_res,
        ):
            try:
                lf_res = lf.resolve()
            except (OSError, RuntimeError):
                continue
            if lf_res in shared_seen:
                continue
            shared_seen.add(lf_res)
            if lf.name == "packed-refs.new" and (
                packed_refs_lock_seen
                or lf.with_name("packed-refs.lock").exists()
                or is_link_or_junction(lf.with_name("packed-refs.lock"))
            ):
                continue
            try:
                st = os.lstat(lf)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            owner_checked = False
            is_stale = False
            if 0 < st.st_size < 4096:
                try:
                    raw = lf.read_text(encoding="utf-8", errors="replace").strip()
                except OSError:
                    raw = ""
                if raw.startswith("{"):
                    try:
                        meta = json.loads(raw, parse_constant=_reject_json_constant)
                    except (json.JSONDecodeError, ValueError, TypeError):
                        meta = None
                    if isinstance(meta, dict) and meta.get("pid") is not None:
                        owner_checked = True
                        is_stale = not lock_owner_is_alive(meta)
                elif raw.isascii() and raw.isdigit():
                    pid_val = int(raw)
                    if pid_val > 0:
                        owner_checked = True
                        is_stale = not pid_is_alive(pid_val)
            if not owner_checked:
                is_stale = (now - st.st_mtime) > pidless_stale
            if not is_stale:
                continue
            if is_link_or_junction(lf):
                continue
            try:
                st2 = os.lstat(lf)
            except OSError:
                continue
            if (st2.st_ino, st2.st_mtime_ns) != (st.st_ino, st.st_mtime_ns):
                continue
            try:
                lf.unlink(missing_ok=True)
                rel_lbl = lf_res.relative_to(base_res).as_posix()
                cleaned.append(rel_lbl)
            except OSError:
                continue
    return cleaned


def _read_batch_lock_meta(lock_dir: Path) -> tuple[bool, dict[str, Any] | None, float]:
    """Return `(is_link, owner_meta, latest_mtime)` for a `.oma/batch/{lock,send.lock}` directory."""
    if is_link_or_junction(lock_dir):
        return True, None, time.time()
    try:
        latest_mtime = lock_dir.stat().st_mtime
    except OSError:
        return False, None, time.time()
    pid_f = lock_dir / "pid"
    if is_link_or_junction(pid_f):
        return True, None, latest_mtime
    if not pid_f.is_file():
        return False, None, latest_mtime
    try:
        pid_st = os.lstat(pid_f)
        latest_mtime = max(latest_mtime, pid_st.st_mtime)
        if not stat.S_ISREG(pid_st.st_mode) or pid_st.st_size > 4096:
            return False, None, latest_mtime
        raw = pid_f.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return False, None, latest_mtime
    if not raw:
        return False, None, latest_mtime
    if raw.startswith("{"):
        try:
            parsed = json.loads(raw, parse_constant=_reject_json_constant)
        except (json.JSONDecodeError, ValueError, TypeError):
            return False, None, latest_mtime
        if isinstance(parsed, dict) and parsed.get("pid") is not None:
            return False, parsed, latest_mtime
        return False, None, latest_mtime
    if not (raw.isascii() and raw.isdigit()):
        return False, None, latest_mtime
    pid_val = int(raw)
    if pid_val <= 0:
        return False, None, latest_mtime
    meta: dict[str, Any] = {"pid": pid_val}
    for key in ("boot_id", "proc_start"):
        aux_f = lock_dir / key
        if is_link_or_junction(aux_f):
            return True, None, latest_mtime
        if aux_f.is_file():
            try:
                aux_val = aux_f.read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                aux_val = ""
            if aux_val:
                meta[key] = aux_val
    return False, meta, latest_mtime


def _unlink_link_nofollow(target: Path) -> None:
    if sys.platform == "win32":
        is_dir_link = False
        isj = getattr(os.path, "isjunction", None)
        if callable(isj):
            try:
                is_dir_link = bool(isj(target))
            except OSError:
                is_dir_link = False
        if not is_dir_link:
            try:
                is_dir_link = stat.S_ISDIR(os.lstat(target).st_mode)
            except OSError:
                is_dir_link = False
        if is_dir_link:
            try:
                os.rmdir(target)
                return
            except FileNotFoundError:
                return
            except OSError:
                pass
    try:
        os.unlink(target)
    except FileNotFoundError:
        return
    except (PermissionError, IsADirectoryError):
        if sys.platform == "win32":
            try:
                os.rmdir(target)
            except OSError:
                pass
    except OSError:
        pass


def _unlink_file_retry(target: Path) -> None:
    try:
        os.unlink(target)
    except FileNotFoundError:
        return
    except PermissionError:
        if sys.platform == "win32" and not is_link_or_junction(target):
            try:
                os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
            except OSError:
                pass
            try:
                os.unlink(target)
            except OSError:
                pass
    except OSError:
        pass


def _rmdir_retry(target: Path) -> None:
    try:
        os.rmdir(target)
    except FileNotFoundError:
        return
    except PermissionError:
        if sys.platform == "win32" and not is_link_or_junction(target):
            try:
                os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
            except OSError:
                pass
            try:
                os.rmdir(target)
            except OSError:
                pass
    except OSError:
        pass


def _rmtree_nofollow(path: Path) -> None:
    """Remove a directory tree without descending into symlinks or NTFS junctions."""
    root = Path(path)
    if is_link_or_junction(root):
        _unlink_link_nofollow(root)
        return
    try:
        st = os.lstat(root)
    except OSError:
        return
    if not stat.S_ISDIR(st.st_mode):
        _unlink_file_retry(root)
        return

    stack: list[tuple[Path, bool]] = [(root, False)]
    while stack:
        cur, ready_to_rmdir = stack.pop()
        if ready_to_rmdir:
            if is_link_or_junction(cur):
                _unlink_link_nofollow(cur)
            else:
                _rmdir_retry(cur)
            continue
        if is_link_or_junction(cur):
            _unlink_link_nofollow(cur)
            continue
        stack.append((cur, True))
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    ep = Path(entry.path)
                    try:
                        if entry.is_symlink() or is_link_or_junction(ep):
                            _unlink_link_nofollow(ep)
                        elif entry.is_dir(follow_symlinks=False):
                            stack.append((ep, False))
                        else:
                            _unlink_file_retry(ep)
                    except OSError:
                        continue
        except OSError:
            continue


def batch_lock_is_live(oma_dir: Path, *, stale_sec: float = STALE_LOCK_SEC) -> bool:
    """Return True if `.oma/batch/{lock,send.lock}` appears held by a live or fresh owner."""
    raw_oma = os.fspath(oma_dir) if isinstance(oma_dir, os.PathLike) else str(oma_dir)
    if not raw_oma or "\x00" in raw_oma or is_unc_or_network_path(raw_oma):
        return False
    root_p = Path(raw_oma)
    dot_oma = root_p / ".oma"
    bdir = dot_oma / "batch"
    if (
        is_link_or_junction(root_p)
        or is_link_or_junction(dot_oma)
        or is_link_or_junction(bdir)
        or not bdir.is_dir()
    ):
        return False
    eff_stale = _safe_finite_float(stale_sec)
    if eff_stale is None or eff_stale < 0.0:
        eff_stale = STALE_LOCK_SEC
    from .resources import lock_owner_is_alive

    now = time.time()
    for lname in ("lock", "send.lock"):
        ldir = bdir / lname
        if is_link_or_junction(ldir) or not ldir.is_dir():
            continue
        is_link, meta, latest_mtime = _read_batch_lock_meta(ldir)
        if is_link:
            continue
        if meta is not None:
            if lock_owner_is_alive(meta):
                return True
        elif (now - latest_mtime) <= eff_stale:
            return True
    return False


def clean_stale_batch_locks(
    oma_dir: Path,
    *,
    stale_sec: float = 300.0,
    force_after_kill: bool = False,
) -> list[str]:
    """Remove stale `.oma/batch/{lock,send.lock}` dirs after verifying owner PID/boot/start liveness.

    When `force_after_kill=True`, bypasses PID/age checks (callers MUST hold `checkout_sync_lock`
    and `claims/send.lock` after tearing down the child process tree/Job Object).
    """
    raw_oma = os.fspath(oma_dir) if isinstance(oma_dir, os.PathLike) else str(oma_dir)
    if not raw_oma or "\x00" in raw_oma or is_unc_or_network_path(raw_oma):
        return []
    eff_stale = _safe_finite_float(stale_sec)
    if eff_stale is None or eff_stale < 0.0:
        eff_stale = 300.0
    root_p = Path(raw_oma)
    dot_oma = root_p / ".oma"
    bdir = dot_oma / "batch"
    if (
        is_link_or_junction(root_p)
        or is_link_or_junction(dot_oma)
        or is_link_or_junction(bdir)
        or not bdir.is_dir()
    ):
        return []

    from .resources import lock_owner_is_alive

    now = time.time()
    cleaned: list[str] = []
    for lname in ("lock", "send.lock"):
        ldir = bdir / lname
        if is_link_or_junction(ldir) or not ldir.is_dir():
            continue
        if not force_after_kill:
            is_link, meta, latest_mtime = _read_batch_lock_meta(ldir)
            if is_link:
                continue
            if meta is not None:
                if lock_owner_is_alive(meta):
                    continue
            else:
                if (now - latest_mtime) <= eff_stale:
                    continue
        if is_link_or_junction(ldir):
            continue
        _rmtree_nofollow(ldir)
        if not ldir.exists():
            cleaned.append(f".oma/batch/{lname}")
    return cleaned


def clean_idle_batch_locks(cfg: "FleetConfig", repo: Path, *, stale_sec: float) -> list[str]:
    """Do not infer a dead Git Bash owner from a native PID while Fleet holds this checkout."""
    from .lean_ops import checkout_sync_lock_path

    with file_lock(checkout_sync_lock_path(cfg, repo), nonblocking=True) as idle:
        return clean_stale_batch_locks(repo, stale_sec=stale_sec) if idle else []


def cleanup_stale_git_and_batch_locks(
    cfg: "FleetConfig",
    *,
    stale_sec: float = STALE_LOCK_SEC,
    include_submitter_batch_locks: bool = True,
) -> dict[str, list[str]]:
    """Clean stale Git and `.oma/batch` locks across main and submitter checkouts safely."""
    from .lean_ops import checkout_sync_lock_path

    repos: list[tuple[str, Path, bool]] = []
    seen_resolved: set[Path] = set()

    def _add_repo(label: str, cand: Path, *, is_submitter: bool) -> None:
        if is_unc_or_network_path(cand) or is_link_or_junction(cand) or not cand.is_dir():
            return
        try:
            res = cand.resolve()
        except (OSError, RuntimeError):
            return
        if res not in seen_resolved:
            seen_resolved.add(res)
            repos.append((label, cand, is_submitter))

    _add_repo("open-math-agents", cfg.paths.oma_root, is_submitter=False)
    for sname in cfg.submitter_names:
        _add_repo(sname, cfg.paths.submitter_oma(sname), is_submitter=True)
    if cfg.paths.workers_dir.is_dir() and not is_link_or_junction(cfg.paths.workers_dir):
        for child in sorted(cfg.paths.workers_dir.glob("submitter*")):
            if not is_link_or_junction(child) and child.is_dir():
                _add_repo(child.name, child / "open-math-agents", is_submitter=True)

    git_locks: list[str] = []
    batch_locks: list[str] = []
    seen_git_locks: set[Path] = set()
    for label, repo, is_sub in repos:
        want_batch = include_submitter_batch_locks or not is_sub
        with file_lock(checkout_sync_lock_path(cfg, repo), nonblocking=True) as idle:
            if not idle:
                continue
            for rel in clean_stale_git_locks(
                repo,
                boundary_root=cfg.paths.root,
                stale_sec=stale_sec,
                seen_resolved=seen_git_locks,
                include_common_dir=(not is_sub),
            ):
                git_locks.append(f"{label}:{rel}")
            if want_batch:
                for rel in clean_stale_batch_locks(repo, stale_sec=stale_sec):
                    batch_locks.append(f"{label}:{rel}")
    return {"git_locks": git_locks, "batch_locks": batch_locks}


def _fsync_dir_posix(directory: Path) -> None:
    if os.name == "nt":
        return
    dir_fd: int | None = None
    try:
        dir_fd = os.open(str(directory), os.O_RDONLY)
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        if dir_fd is not None:
            try:
                os.close(dir_fd)
            except OSError:
                pass


def _write_all_bytes(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError("Short write (0 bytes written) to lock file.")
        written += n


def replace_with_retry(
    src: Path,
    dst: Path,
    *,
    attempts: int = 8,
    base_sleep_sec: float = 0.02,
) -> None:
    """Replace `dst` with `src`, retrying PermissionError and Windows sharing violations."""
    total_attempts = max(1, int(attempts))
    sleep_base = max(0.0, float(base_sleep_sec))
    use_ext = os.name == "nt" and (len(str(src)) >= 248 or len(str(dst)) >= 248)
    src_p = Path(_win32_extended_path(src)) if use_ext else src
    dst_p = Path(_win32_extended_path(dst)) if use_ext else dst
    last_err: OSError | None = None
    for attempt in range(total_attempts):
        try:
            src_p.replace(dst_p)
            return
        except PermissionError as exc:
            last_err = exc
        except OSError as exc:
            if getattr(exc, "winerror", None) in (5, 32, 33):
                last_err = exc
            else:
                raise
        if attempt + 1 < total_attempts and sleep_base > 0.0:
            time.sleep(sleep_base * (attempt + 1))
    if last_err is not None:
        raise last_err


def atomic_write_bytes(path: Path, data: bytes, *, mode: int | None = None) -> None:
    """Atomically write bytes via O_EXCL PID+random-nonce sibling temp file + fsync + replace."""
    if is_link_or_junction(path.parent) or is_link_or_junction(path):
        raise ValueError(f"Refusing to write through symlink/junction: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    if is_link_or_junction(path.parent) or is_link_or_junction(path):
        raise ValueError(f"Refusing to write through symlink/junction: {path}")
    tmp = path.parent / f".{path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    open_mode = 0o666 if mode is None else mode
    try:
        fd = os.open(
            _win32_extended_path(tmp) if os.name == "nt" else str(tmp),
            open_flags,
            open_mode,
        )
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        if mode is not None and os.name != "nt":
            os.chmod(tmp, mode)
        replace_with_retry(tmp, path)
        _fsync_dir_posix(path.parent)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def atomic_write_text(path: Path, text: str, *, mode: int | None = None) -> None:
    """Atomically write UTF-8 text with LF line endings."""
    atomic_write_bytes(path, text.replace("\r\n", "\n").encode("utf-8"), mode=mode)


def open_atomic_append_log(path: Path) -> BinaryIO:
    """Open a log file for kernel-atomic append so live copytruncate never leaves null holes.

    On Windows, opens strictly with ``FILE_APPEND_DATA | SYNCHRONIZE`` (omitting
    ``FILE_WRITE_DATA``) so every child write appends at current EOF even after
    external truncation. On POSIX, opens with ``O_APPEND | O_NOFOLLOW``.
    """
    lp = Path(path)
    if is_link_or_junction(lp):
        raise OSError(f"Refusing to write log through symlink/junction: {lp}")
    lp.parent.mkdir(parents=True, exist_ok=True)
    if is_link_or_junction(lp):
        raise OSError(f"Refusing to write log through symlink/junction: {lp}")

    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        class _SECURITY_ATTRIBUTES(ctypes.Structure):
            _fields_ = [
                ("nLength", wintypes.DWORD),
                ("lpSecurityDescriptor", wintypes.LPVOID),
                ("bInheritHandle", wintypes.BOOL),
            ]

        kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(_SECURITY_ATTRIBUTES),
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        kernel32.CreateFileW.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        file_append_data = 0x0004
        synchronize = 0x00100000
        share_all = 0x00000001 | 0x00000002 | 0x00000004
        open_always = 4
        file_attr_normal = 0x80
        invalid_handle = ctypes.c_void_p(-1).value

        sa = _SECURITY_ATTRIBUTES(ctypes.sizeof(_SECURITY_ATTRIBUTES), None, True)
        handle = kernel32.CreateFileW(
            str(lp),
            file_append_data | synchronize,
            share_all,
            ctypes.byref(sa),
            open_always,
            file_attr_normal,
            None,
        )
        if handle is None or int(handle) == invalid_handle:
            err = ctypes.get_last_error()
            raise OSError(err, f"CreateFileW failed for append log {lp}", str(lp))
        try:
            fd = msvcrt.open_osfhandle(int(handle), os.O_WRONLY | os.O_APPEND)
        except BaseException:
            kernel32.CloseHandle(handle)
            raise
        try:
            return os.fdopen(fd, "wb")
        except BaseException:
            os.close(fd)
            raise

    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(lp), flags, 0o600)
    try:
        return os.fdopen(fd, "ab")
    except BaseException:
        os.close(fd)
        raise


@contextmanager
def file_lock(
    lock_path: Path,
    *,
    timeout_sec: float = 10.0,
    poll_sec: float = 0.02,
    nonblocking: bool = False,
) -> Iterator[bool]:
    """Acquire a kernel-released cross-process advisory file lock without unlinking its inode."""
    lp = Path(lock_path)
    if is_link_or_junction(lp):
        raise ValueError(f"Refusing to lock symlink/junction: {lp}")
    lp.parent.mkdir(parents=True, exist_ok=True)
    if is_link_or_junction(lp):
        raise ValueError(f"Refusing to lock symlink/junction: {lp}")

    flags = os.O_CREAT | os.O_RDWR
    if os.name != "nt":
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(str(lp), flags, 0o600)
    else:
        fd = os.open(str(lp), flags | getattr(os, "O_BINARY", 0))

    acquired = False
    try:
        if os.name == "nt":
            try:
                if os.fstat(fd).st_size == 0:
                    os.lseek(fd, 0, os.SEEK_SET)
                    os.write(fd, b"\n")
            except OSError:
                pass
        timeout = max(0.0, float(timeout_sec))
        poll = max(0.005, float(poll_sec))
        deadline = time.monotonic() + timeout
        while True:
            try:
                if os.name == "nt":
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
                break
            except (BlockingIOError, PermissionError, OSError) as exc:
                if os.name != "nt":
                    if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EACCES):
                        raise
                else:
                    if (
                        not isinstance(exc, (BlockingIOError, PermissionError))
                        and exc.errno not in (errno.EACCES, errno.EDEADLK, errno.EAGAIN, errno.EWOULDBLOCK)
                        and getattr(exc, "winerror", None) not in (5, 32, 33)
                    ):
                        raise
                if nonblocking or time.monotonic() >= deadline:
                    break
                time.sleep(min(poll, max(0.005, deadline - time.monotonic())))
        yield acquired
    finally:
        if acquired:
            try:
                if os.name == "nt":
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        try:
            os.close(fd)
        except OSError:
            pass


def acquire_reapable_lock(
    lock_path: Path,
    *,
    payload: str,
    is_stale_fn: Callable[[Path], bool],
    timeout_sec: float = 0.0,
    poll_sec: float = 0.02,
    mode: int = 0o600,
) -> int | None:
    """Acquire an exclusive reapable lock file, serializing stale-check -> unlink -> O_EXCL under `.guard`."""
    lp = Path(lock_path)
    if is_link_or_junction(lp):
        raise ValueError(f"Refusing to acquire symlink/junction lock: {lp}")
    lp.parent.mkdir(parents=True, exist_ok=True)
    guard_path = lp.with_name(lp.name + ".guard")
    timeout = max(0.0, float(timeout_sec))
    poll = max(0.005, float(poll_sec))
    deadline = time.monotonic() + timeout
    guard_timeout = max(5.0, timeout)
    encoded = payload.encode("utf-8")

    while True:
        with file_lock(guard_path, timeout_sec=guard_timeout, poll_sec=min(0.02, poll)) as have_guard:
            if not have_guard:
                return None
            if is_link_or_junction(lp):
                raise ValueError(f"Refusing to acquire symlink/junction lock: {lp}")
            for attempt in range(2):
                try:
                    if sys.platform != "win32":
                        fd = os.open(str(lp), os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode)
                    else:
                        fd = os.open(
                            str(lp),
                            os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0),
                        )
                except FileExistsError:
                    if attempt > 0:
                        break
                    try:
                        st_pre = os.lstat(lp)
                    except FileNotFoundError:
                        continue
                    if is_link_or_junction(lp):
                        raise ValueError(f"Refusing to reap symlink/junction lock: {lp}")
                    try:
                        stale = bool(is_stale_fn(lp))
                    except Exception:
                        stale = False
                    if not stale:
                        break
                    try:
                        st_post = os.lstat(lp)
                    except FileNotFoundError:
                        continue
                    if is_link_or_junction(lp):
                        raise ValueError(f"Refusing to reap symlink/junction lock: {lp}")
                    if (st_pre.st_ino, st_pre.st_mtime_ns) != (st_post.st_ino, st_post.st_mtime_ns):
                        break
                    try:
                        lp.unlink()
                    except FileNotFoundError:
                        pass
                    except OSError:
                        break
                    continue
                try:
                    _write_all_bytes(fd, encoded)
                    try:
                        os.fsync(fd)
                    except OSError:
                        pass
                    _fsync_dir_posix(lp.parent)
                except BaseException:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                    try:
                        lp.unlink(missing_ok=True)
                    except OSError:
                        pass
                    raise
                return fd
        if timeout <= 0.0 or time.monotonic() >= deadline:
            return None
        time.sleep(min(poll, max(0.005, deadline - time.monotonic())))


def release_reapable_lock(
    lock_path: Path,
    *,
    expected_token: str = "",
    expected_ino: int | None = None,
    owner_pid: int | None = None,
) -> bool:
    """Release a reapable lock file under `.guard`, refusing unlink if ownership checks mismatch."""
    lp = Path(lock_path)
    if is_link_or_junction(lp):
        return False
    if not lp.parent.is_dir():
        return False
    try:
        os.lstat(lp)
    except (FileNotFoundError, OSError):
        return False

    guard_path = lp.with_name(lp.name + ".guard")
    with file_lock(guard_path, timeout_sec=5.0, poll_sec=0.02) as have_guard:
        if not have_guard or is_link_or_junction(lp):
            return False
        try:
            st = os.lstat(lp)
        except (FileNotFoundError, OSError):
            return False
        if not stat.S_ISREG(st.st_mode):
            return False
        if expected_ino is not None and st.st_ino != expected_ino:
            return False
        if expected_token or owner_pid is not None:
            try:
                content = lp.read_text(encoding="utf-8-sig")
            except (OSError, UnicodeDecodeError):
                return False
            if expected_token and expected_token not in content:
                return False
            if owner_pid is not None:
                parsed: Any = None
                try:
                    parsed = json.loads(content, parse_constant=_reject_json_constant)
                except (json.JSONDecodeError, ValueError, TypeError):
                    parsed = None
                if isinstance(parsed, dict) and "pid" in parsed:
                    raw_pid = parsed.get("pid")
                    if isinstance(raw_pid, bool) or raw_pid != owner_pid:
                        return False
                elif expected_ino is None or st.st_ino != expected_ino:
                    return False
        try:
            lp.unlink()
        except (FileNotFoundError, OSError):
            return False
        _fsync_dir_posix(lp.parent)
        return True


def validate_pool_model(raw: Any) -> str:
    """Validate and normalize a pool `model` identifier, rejecting CLI flags and shell metacharacters."""
    if raw is None:
        return "default"
    if isinstance(raw, (bool, dict, list, tuple, set)):
        raise ValueError(f"Invalid pool model {raw!r}: must be a string.")
    s = raw if isinstance(raw, str) else str(raw)
    if any(ord(c) < 32 or ord(c) == 127 for c in s):
        raise ValueError(f"Invalid pool model {raw!r}: control characters are not allowed.")
    val = s.strip()
    if not val:
        return "default"
    if not VALID_POOL_MODEL_RE.fullmatch(val):
        raise ValueError(
            f"Invalid pool model {raw!r}: must match {VALID_POOL_MODEL_RE.pattern!r} "
            "with no leading '-', whitespace, quotes, or shell metacharacters."
        )
    return val


def validate_problem_id(raw: Any) -> str:
    """Validate and normalize a problem_id, rejecting traversal, control chars, and Windows device names."""
    if not isinstance(raw, str):
        raise ValueError(f"Invalid problem_id {raw!r}: must be a string.")
    if any(ord(c) < 32 or ord(c) == 127 for c in raw):
        raise ValueError(f"Invalid problem_id {raw!r}: control characters are not allowed.")
    pid = raw.strip()
    if pid.endswith(".lean"):
        pid = pid[:-5]
    if (
        not pid
        or "/" in pid
        or "\\" in pid
        or ".." in pid
        or ":" in pid
        or "\x00" in pid
        or pid.endswith(".")
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in pid)
        or not SAFE_PROBLEM_ID_RE.fullmatch(pid)
    ):
        raise ValueError(
            f"Invalid problem_id {raw!r}: must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,199}}$ "
            "with no path separators, ':', '..', whitespace, control chars, or trailing '.'."
        )
    if pid.split(".", 1)[0].upper() in WIN_RESERVED_DEVICE_NAMES:
        raise ValueError(f"Invalid problem_id {raw!r}: reserved filesystem device name.")
    return pid


def validate_git_sha(raw: Any, *, allow_head: bool = False) -> str:
    """Validate a strict full Git SHA-1 (40 hex) or SHA-256 (64 hex), optionally allowing 'HEAD'."""
    if not isinstance(raw, str):
        raise ValueError(f"Invalid git SHA {raw!r}: must be a string.")
    if any(ord(c) < 32 or ord(c) == 127 for c in raw):
        raise ValueError(f"Invalid git SHA {raw!r}: control characters are not allowed.")
    s = raw.strip()
    if allow_head and s == "HEAD":
        return "HEAD"
    if not _GIT_SHA_RE.fullmatch(s):
        raise ValueError(
            f"Invalid git SHA {raw!r}: expected full 40-hex SHA-1 or 64-hex SHA-256"
            + (" (or 'HEAD')" if allow_head else "")
            + "."
        )
    return s


def is_unc_or_network_path(raw: str | Path) -> bool:
    """Lexically detect UNC/network paths BEFORE any lstat/resolve filesystem call."""
    s = os.fspath(raw) if isinstance(raw, os.PathLike) else str(raw)
    if not s:
        return False
    norm = s.replace("/", "\\")
    up = norm.upper()
    if up.startswith("\\\\?\\UNC\\") or up.startswith("\\\\.\\UNC\\"):
        return True
    return norm.startswith("\\\\")


def _check_no_links_at_or_under_base(cand: Path, base_resolved: Path, raw_label: str) -> None:
    """Walk every path component of `cand` and reject symlinks/junctions at/under or pointing into `base_resolved`."""
    parts = cand.parts
    if not parts:
        return
    cur = Path(parts[0])
    entered_base = False
    try:
        if cur.resolve() == base_resolved:
            entered_base = True
    except (OSError, RuntimeError):
        pass

    for part in parts[1:]:
        cur = cur / part
        if part in (".", ".."):
            continue
        is_link = is_link_or_junction(cur)
        if entered_base:
            if is_link:
                raise ValueError(f"Symlinks/junctions are not allowed under base_dir: {raw_label!r}")
        else:
            if is_link:
                # Permit OS-level ancestor symlinks strictly above base_resolved (e.g. /var -> /private/var),
                # but reject any symlink/junction located at/inside base_resolved or pointing into base_resolved.
                try:
                    link_target = cur.resolve()
                except (OSError, RuntimeError):
                    link_target = None
                if link_target is not None and link_target.is_relative_to(base_resolved):
                    raise ValueError(f"Symlinks/junctions are not allowed under base_dir: {raw_label!r}")
                if Path(os.path.normpath(str(cur))).is_relative_to(base_resolved):
                    raise ValueError(f"Symlinks/junctions are not allowed under base_dir: {raw_label!r}")
            else:
                try:
                    if cur.resolve() == base_resolved:
                        entered_base = True
                except (OSError, RuntimeError):
                    pass


def ensure_contained_path(
    path: Path,
    base_dir: Path,
    *,
    allow_missing: bool = False,
    require_file: bool = False,
) -> Path:
    """Verify `path` is lexically and physically contained inside `base_dir` with no UNC paths or symlinks/junctions."""
    raw_path_s = os.fspath(path) if isinstance(path, os.PathLike) else str(path)
    raw_base_s = os.fspath(base_dir) if isinstance(base_dir, os.PathLike) else str(base_dir)
    if not raw_path_s or not raw_base_s:
        raise ValueError("Path and base_dir must be non-empty.")
    if "\x00" in raw_path_s or "\x00" in raw_base_s:
        raise ValueError("Null bytes are not allowed in paths.")
    if is_unc_or_network_path(raw_path_s):
        raise ValueError(f"UNC/network path is not allowed: {raw_path_s!r}")
    if is_unc_or_network_path(raw_base_s):
        raise ValueError(f"UNC/network base_dir is not allowed: {raw_base_s!r}")

    p = Path(raw_path_s)
    b = Path(raw_base_s)
    if not p.is_absolute() and (p.drive or p.root):
        raise ValueError(f"Drive-relative or root-relative path escapes base_dir: {raw_path_s!r}")
    if is_link_or_junction(b):
        raise ValueError(f"base_dir must not be a symlink or junction: {raw_base_s!r}")

    try:
        base_resolved = b.resolve()
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"Could not resolve base_dir {raw_base_s!r}: {exc}") from exc

    cand = p if p.is_absolute() else (base_resolved / p)

    _check_no_links_at_or_under_base(cand, base_resolved, raw_path_s)
    norm_cand = Path(os.path.normpath(str(cand)))
    if norm_cand != cand:
        _check_no_links_at_or_under_base(norm_cand, base_resolved, raw_path_s)

    try:
        resolved = cand.resolve()
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"Could not resolve path {raw_path_s!r}: {exc}") from exc

    if not resolved.is_relative_to(base_resolved):
        raise ValueError(f"Path escapes base_dir: {raw_path_s!r}")

    cur = base_resolved
    if is_link_or_junction(cur):
        raise ValueError(f"base_dir must not be a symlink or junction: {raw_base_s!r}")
    for part in resolved.relative_to(base_resolved).parts:
        cur = cur / part
        if is_link_or_junction(cur):
            raise ValueError(f"Symlinks/junctions are not allowed under base_dir: {raw_path_s!r}")

    if not allow_missing and not resolved.exists():
        raise ValueError(f"Path does not exist: {raw_path_s!r}")
    if require_file and (not allow_missing or resolved.exists()) and not resolved.is_file():
        raise ValueError(f"Path is not a regular file: {raw_path_s!r}")
    return resolved


def _parse_ipv4_aton(host: str) -> int | None:
    """Parse 1-4 part inet_aton-style decimal/octal/hex IPv4 literals into a 32-bit int."""
    parts = host.split(".")
    if not (1 <= len(parts) <= 4):
        return None
    nums: list[int] = []
    for part in parts:
        if not part:
            return None
        if re.fullmatch(r"0[xX][0-9a-fA-F]+", part):
            nums.append(int(part, 16))
        elif re.fullmatch(r"0[0-7]+", part):
            nums.append(int(part, 8))
        elif re.fullmatch(r"[0-9]+", part):
            nums.append(int(part, 10))
        else:
            return None
    if len(nums) == 1:
        val = nums[0]
        return val if 0 <= val <= 0xFFFFFFFF else None
    if len(nums) == 2:
        if not (0 <= nums[0] <= 0xFF and 0 <= nums[1] <= 0xFFFFFF):
            return None
        return (nums[0] << 24) | nums[1]
    if len(nums) == 3:
        if not (0 <= nums[0] <= 0xFF and 0 <= nums[1] <= 0xFF and 0 <= nums[2] <= 0xFFFF):
            return None
        return (nums[0] << 24) | (nums[1] << 16) | nums[2]
    if not all(0 <= n <= 0xFF for n in nums):
        return None
    return (nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]


def is_blocked_metadata_or_link_local_host(hostname: str) -> bool:
    """Return True for link-local or cloud metadata hosts incl. non-canonical IPv4 and IPv6-embedded forms."""
    import ipaddress

    h = str(hostname or "").strip().lower().rstrip(".")
    if not h:
        return True
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if "%" in h:
        h = h.split("%", 1)[0]
    if h in _BLOCKED_METADATA_HOSTS or h.endswith(".metadata.google.internal"):
        return True
    try:
        ip = ipaddress.ip_address(h)
        if ip.is_link_local:
            return True
        if isinstance(ip, ipaddress.IPv6Address):
            if ip.ipv4_mapped is not None and ip.ipv4_mapped.is_link_local:
                return True
            if str(ip) in _BLOCKED_METADATA_HOSTS:
                return True
            # Deprecated IPv4-compatible IPv6 (e.g. ::169.254.169.254), excluding :: and ::1
            packed = ip.packed
            if packed[:12] == b"\x00" * 12 and packed[12:] not in (b"\x00\x00\x00\x00", b"\x00\x00\x00\x01"):
                if ipaddress.IPv4Address(packed[12:]).is_link_local:
                    return True
        return False
    except ValueError:
        pass
    ip_int = _parse_ipv4_aton(h)
    if ip_int is not None:
        return ipaddress.IPv4Address(ip_int).is_link_local
    return False


def is_loopback_host(host: str) -> bool:
    """Return True if `host` is localhost or a loopback IPv4/IPv6 (incl. IPv4-mapped) literal."""
    import ipaddress

    h = str(host or "").strip().lower().rstrip(".")
    if not h:
        return False
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if "%" in h:
        h = h.split("%", 1)[0]
    if h == "localhost":
        return True
    try:
        ip_obj = ipaddress.ip_address(h)
        return bool(
            ip_obj.is_loopback
            or (
                isinstance(ip_obj, ipaddress.IPv6Address)
                and ip_obj.ipv4_mapped is not None
                and ip_obj.ipv4_mapped.is_loopback
            )
        )
    except ValueError:
        return False


def _parse_brace_quantifier(token: str) -> tuple[int, int | None]:
    inner = token[1:-1]
    if "," not in inner:
        n = int(inner)
        return n, n
    lo_s, hi_s = inner.split(",", 1)
    lo = int(lo_s) if lo_s else 0
    hi = int(hi_s) if hi_s else None
    return lo, hi


def _scan_regex_safety(pattern: str) -> tuple[bool, str]:
    """Inspect a regex pattern for ReDoS-prone constructs, backreferences, or ambiguous syntax."""
    n = len(pattern)
    i = 0
    in_char_class = False
    char_class_pos = 0
    char_class_negated = False
    char_class_atoms = 0
    # Stack frames: [has_quantifier, has_alternation, cur_branch_wildcards, max_branch_wildcards]
    group_stack: list[list[Any]] = [[False, False, 0, 0]]

    def _quantifier_at(pos: int) -> tuple[str, int, int, int | None] | None:
        if pos >= n:
            return None
        ch = pattern[pos]
        if ch == "*":
            return ("*", 1, 0, None)
        if ch == "+":
            return ("+", 1, 1, None)
        if ch == "?":
            return ("?", 1, 0, 1)
        if ch == "{":
            m = _BRACE_QUANT_RE.match(pattern, pos)
            if m is not None:
                tok = m.group(0)
                lo, hi = _parse_brace_quantifier(tok)
                return (tok, len(tok), lo, hi)
        return None

    def _is_huge_bound(lo: int, hi: int | None) -> bool:
        return lo > _MAX_BOUNDED_QUANT_REPEAT or (hi is not None and hi > _MAX_BOUNDED_QUANT_REPEAT)

    def _is_repeating_quant(lo: int, hi: int | None) -> bool:
        return hi is None or hi > 1

    def _note_quantifier(*, is_wildcard: bool, lo: int, hi: int | None) -> bool:
        if _is_huge_bound(lo, hi):
            return False
        frame = group_stack[-1]
        frame[0] = True
        if is_wildcard and (hi is None or hi > 1):
            frame[2] += 1
            if frame[2] > _MAX_WILDCARD_REPEATS_PER_BRANCH:
                return False
        return True

    while i < n:
        ch = pattern[i]
        if ch == "\\":
            if i + 1 >= n:
                return False, "Trailing unescaped backslash in regex pattern."
            nxt = pattern[i + 1]
            if in_char_class:
                char_class_atoms += 1
                char_class_pos += 1
                i += 2
                continue
            if nxt in "123456789":
                return False, "Regex backreferences are not allowed."
            is_broad = nxt in _BROAD_ESCAPE_ATOMS
            q = _quantifier_at(i + 2)
            if q is not None:
                _, qlen, lo, hi = q
                if not _note_quantifier(is_wildcard=is_broad, lo=lo, hi=hi):
                    return False, "Unsafe quantifier bound or wildcard chain in regex pattern."
                i += 2 + qlen
                continue
            i += 2
            continue
        if in_char_class:
            if char_class_pos == 0 and ch == "^":
                char_class_negated = True
                char_class_pos += 1
                i += 1
                continue
            if ch == "]" and (char_class_pos > 1 or (char_class_pos == 1 and not char_class_negated)):
                in_char_class = False
                is_broad_class = char_class_negated or char_class_atoms > 1
                q = _quantifier_at(i + 1)
                if q is not None:
                    _, qlen, lo, hi = q
                    if not _note_quantifier(is_wildcard=is_broad_class, lo=lo, hi=hi):
                        return False, "Unsafe quantifier bound or wildcard chain in regex pattern."
                    i += 1 + qlen
                    continue
                i += 1
                continue
            char_class_atoms += 1
            char_class_pos += 1
            i += 1
            continue
        if ch == "[":
            in_char_class = True
            char_class_pos = 0
            char_class_negated = False
            char_class_atoms = 0
            i += 1
            continue
        if ch == ".":
            q = _quantifier_at(i + 1)
            if q is not None:
                _, qlen, lo, hi = q
                if not _note_quantifier(is_wildcard=True, lo=lo, hi=hi):
                    return False, "Unsafe quantifier bound or wildcard chain in regex pattern."
                i += 1 + qlen
                continue
            i += 1
            continue
        if ch == "|":
            frame = group_stack[-1]
            frame[1] = True
            if frame[2] > frame[3]:
                frame[3] = frame[2]
            frame[2] = 0
            i += 1
            continue
        if ch == "(":
            group_stack.append([False, False, 0, 0])
            if i + 1 < n and pattern[i + 1] == "?":
                if i + 2 >= n:
                    return False, "Truncated regex group prefix."
                nxt = pattern[i + 2]
                if nxt == "#":
                    return False, "Inline regex comments are not allowed."
                if nxt in ("a", "i", "L", "m", "s", "u", "x", "-"):
                    return False, "Inline regex flags are not allowed."
                if nxt in (":", "=", "!"):
                    i += 3
                    continue
                if nxt == "<" and i + 3 < n and pattern[i + 3] in ("=", "!"):
                    i += 4
                    continue
                if nxt == "P":
                    if i + 3 < n and pattern[i + 3] == "=":
                        return False, "Regex backreferences are not allowed."
                    if i + 3 < n and pattern[i + 3] == "<":
                        end_gt = pattern.find(">", i + 4)
                        if end_gt == -1 or end_gt == i + 4:
                            return False, "Invalid named capturing group in regex pattern."
                        i = end_gt + 1
                        continue
                    return False, "Unsupported regex extension group."
                return False, "Unsupported regex extension group."
            i += 1
            continue
        if ch == ")":
            if len(group_stack) <= 1:
                return False, "Unmatched closing parenthesis in regex pattern."
            had_inner_q, had_inner_alt, cur_wc, max_wc = group_stack.pop()
            group_wc = max(cur_wc, max_wc)
            i += 1
            q = _quantifier_at(i)
            parent = group_stack[-1]
            if q is not None:
                _, qlen, lo, hi = q
                if _is_huge_bound(lo, hi):
                    return False, "Quantifier bound exceeds safe limit in regex pattern."
                if _is_repeating_quant(lo, hi):
                    if had_inner_q or had_inner_alt:
                        return False, "Nested or alternating quantifier rejected in regex pattern."
                    parent[0] = True
                    parent[2] += group_wc
                    if parent[2] > _MAX_WILDCARD_REPEATS_PER_BRANCH:
                        return False, "Wildcard chain exceeds safe limit in regex pattern."
                else:
                    parent[0] = True
                    parent[2] += group_wc
                    if parent[2] > _MAX_WILDCARD_REPEATS_PER_BRANCH:
                        return False, "Wildcard chain exceeds safe limit in regex pattern."
                i += qlen
            else:
                if had_inner_q:
                    parent[0] = True
                if had_inner_alt:
                    parent[1] = True
                parent[2] += group_wc
                if parent[2] > _MAX_WILDCARD_REPEATS_PER_BRANCH:
                    return False, "Wildcard chain exceeds safe limit in regex pattern."
            continue
        q = _quantifier_at(i)
        if q is not None:
            _, qlen, lo, hi = q
            if not _note_quantifier(is_wildcard=False, lo=lo, hi=hi):
                return False, "Quantifier bound exceeds safe limit in regex pattern."
            i += qlen
            continue
        i += 1

    if in_char_class:
        return False, "Unclosed character class in regex pattern."
    if len(group_stack) != 1:
        return False, "Unclosed group in regex pattern."
    root = group_stack[0]
    if max(root[2], root[3]) > _MAX_WILDCARD_REPEATS_PER_BRANCH:
        return False, "Wildcard chain exceeds safe limit in regex pattern."
    return True, ""


def has_nested_quantifier(pattern: str) -> bool:
    """Return True if a regex contains ReDoS-prone nested/alternating quantifiers, backrefs, or unsafe syntax."""
    if not isinstance(pattern, str) or not pattern or "\x00" in pattern:
        return True
    ok, _ = _scan_regex_safety(pattern)
    return not ok


def validate_safe_regex(
    pattern: str,
    flags: str = "",
    *,
    max_len: int = _MAX_SAFE_REGEX_LEN,
) -> re.Pattern[str]:
    """Validate and compile a safe regex pattern from declarative rules or configuration."""
    if not isinstance(pattern, str):
        raise ValueError("Regex pattern must be a string.")
    if not pattern:
        raise ValueError("Regex pattern must not be empty.")
    if "\x00" in pattern:
        raise ValueError("Regex pattern must not contain NUL bytes.")
    if len(pattern) > int(max_len):
        raise ValueError(f"Regex pattern exceeds {int(max_len)} characters.")
    if not isinstance(flags, str) or any(ch not in ("i", "I") for ch in flags):
        raise ValueError(f"Unsupported regex flags: {flags!r}")
    ok, reason = _scan_regex_safety(pattern)
    if not ok:
        raise ValueError(reason)
    re_flags = re.IGNORECASE if ("i" in flags or "I" in flags) else 0
    try:
        return re.compile(pattern, re_flags)
    except re.error as exc:
        raise ValueError(f"Invalid regex pattern: {exc}") from exc


_has_nested_quantifier = has_nested_quantifier


def open_reg_file_nofollow(path: Path) -> BinaryIO:
    """Open an existing regular file without following symlinks or NTFS junctions."""
    p = Path(path)
    if is_unc_or_network_path(p):
        raise OSError(f"Refusing to open UNC/network path: {p}")
    if is_link_or_junction(p):
        raise OSError(f"Refusing to open symlink/junction: {p}")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(
        _win32_extended_path(p) if sys.platform == "win32" else str(p),
        flags,
    )
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"Refusing to open non-regular file: {p}")
        return os.fdopen(fd, "rb")
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def apply_win_private_acl(target_dir: Path) -> bool:
    """Restrict a Windows directory or file ACL to the current user (removing inherited broad grants)."""
    if sys.platform != "win32":
        return False
    import subprocess

    sys_root = (os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows").strip() or r"C:\Windows"
    icacls = Path(sys_root) / "System32" / "icacls.exe"
    if not icacls.is_file():
        return False
    user = (os.environ.get("USERNAME") or "").strip()
    domain = (os.environ.get("USERDOMAIN") or "").strip()
    principal = f"{domain}\\{user}" if domain and user else user
    if not principal:
        return False
    grant_spec = f"{principal}:(OI)(CI)F" if target_dir.is_dir() else f"{principal}:F"
    try:
        kwargs: dict[str, Any] = {}
        cflags = int(getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000))
        if cflags:
            kwargs["creationflags"] = cflags
        proc = subprocess.run(
            [str(icacls), str(target_dir), "/inheritance:r", "/grant:r", grant_spec],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5.0,
            check=False,
            **kwargs,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _replace_preserving_quote(match: re.Match[str]) -> str:
    raw = match.group(0).rstrip()
    prefix = match.group(1)
    if raw.endswith('"'):
        return f'{prefix}"{REDACTED_SENTINEL}"'
    if raw.endswith("'"):
        return f"{prefix}'{REDACTED_SENTINEL}'"
    return f"{prefix}{REDACTED_SENTINEL}"


def redact_url_userinfo(val: str) -> str:
    """Replace embedded URL credentials (`scheme://user:pass@` or `scheme://user@`) with `scheme://<redacted>@`."""
    if not isinstance(val, str):
        val = "" if val is None else str(val)
    if not val:
        return ""
    return _URL_USERINFO_RE.sub(r"\1<redacted>@", val)


def redact_text_secrets(text: str, *, redact_paths: bool = False, redact_win_paths: bool = True) -> str:
    """Scrub URL userinfo/query secrets, headers, CLI secret flags, env assignments, tokens, PEM keys, and user paths."""
    if not isinstance(text, str):
        text = "" if text is None else str(text)
    if not text:
        return ""
    out = redact_url_userinfo(text)
    out = _X_ACCESS_TOKEN_RE.sub(rf"\1{REDACTED_SENTINEL}", out)
    out = _PEM_PRIVATE_KEY_RE.sub(REDACTED_SENTINEL, out)
    out = _AUTH_BEARER_RE.sub(rf"\1{REDACTED_SENTINEL}", out)
    out = _BARE_BEARER_RE.sub(rf"\1{REDACTED_SENTINEL}", out)
    out = _AUTH_BASIC_RE.sub(rf"\1{REDACTED_SENTINEL}", out)
    out = _LTS_TOKEN_HEADER_RE.sub(_replace_preserving_quote, out)
    out = _COOKIE_HEADER_RE.sub(_replace_preserving_quote, out)
    out = _URL_QUERY_SECRET_RE.sub(rf"\1{REDACTED_SENTINEL}", out)
    out = _CLI_TOKEN_FLAG_RE.sub(_replace_preserving_quote, out)
    out = _ENV_ASSIGN_SECRET_RE.sub(_replace_preserving_quote, out)
    out = _TEXT_SECRET_TOKEN_RE.sub(REDACTED_SENTINEL, out)
    if redact_win_paths:
        out = _WIN_USERS_PATH_RE.sub(rf"\1{REDACTED_SENTINEL}", out)
    if redact_paths:
        out = _POSIX_HOME_PATH_RE.sub(rf"\1{REDACTED_SENTINEL}", out)
    return out


def sanitize_error_for_client(exc_or_msg: Any, *, max_len: int = 240) -> str:
    """Redact secrets/URL userinfo, collapse whitespace, and truncate an error message for client display."""
    if exc_or_msg is None:
        raw = ""
    elif isinstance(exc_or_msg, str):
        raw = exc_or_msg
    else:
        raw = str(exc_or_msg)
    if not raw:
        return ""
    scrubbed = redact_text_secrets(raw)
    cleaned = " ".join(_CONTROL_CHAR_RE.sub(" ", scrubbed).split())
    limit = int(max_len)
    if limit <= 0:
        return ""
    if len(cleaned) <= limit:
        return cleaned
    if limit < 4:
        return cleaned[:limit]
    return cleaned[: limit - 3].rstrip() + "..."


def redact_mapping(obj: Any, *, mark_has_secret: bool = False, preserve_paths: bool = False) -> Any:
    """Recursively copy and redact secret keys, key strings, text secrets, and unknown objects."""
    redact_win_paths = not preserve_paths
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        saw_token = False
        token_non_empty = False
        for k, v in obj.items():
            ks_raw = str(k)
            ks = redact_text_secrets(ks_raw, redact_win_paths=redact_win_paths)
            low = ks_raw.lower()
            if not low.startswith("has_") and _SECRET_MAPPING_KEY_RE.search(ks_raw):
                non_empty = bool(v.strip()) if isinstance(v, str) else bool(v)
                out[ks] = REDACTED_SENTINEL if non_empty else ""
                if low == "token":
                    saw_token = True
                    token_non_empty = token_non_empty or non_empty
            else:
                out[ks] = redact_mapping(
                    v, mark_has_secret=mark_has_secret, preserve_paths=preserve_paths
                )
        if mark_has_secret and saw_token:
            out["has_token"] = token_non_empty
        return out
    if isinstance(obj, list):
        return [
            redact_mapping(item, mark_has_secret=mark_has_secret, preserve_paths=preserve_paths)
            for item in obj
        ]
    if isinstance(obj, tuple):
        return tuple(
            redact_mapping(item, mark_has_secret=mark_has_secret, preserve_paths=preserve_paths)
            for item in obj
        )
    if isinstance(obj, str):
        return redact_text_secrets(obj, redact_win_paths=redact_win_paths)
    if obj is None or isinstance(obj, (bool, int, float)):
        return obj
    if isinstance(obj, (bytes, bytearray)):
        return redact_text_secrets(
            bytes(obj).decode("utf-8", errors="replace"), redact_win_paths=redact_win_paths
        )
    return redact_text_secrets(str(obj), redact_win_paths=redact_win_paths)


def _trusted_plugins_file() -> Path:
    return Path.home() / ".lts-fleet" / "trusted_plugins.json"


def _norm_workspace_trust_key(workspace_root: Path | str) -> str:
    resolved_s = _win_expand_short_names(str(Path(workspace_root).resolve()))
    return os.path.normcase(os.path.normpath(resolved_s))


def _is_path_within_trusted_root(
    target_resolved: Path,
    target_key: str,
    root_resolved: Path,
    root_key: str,
) -> bool:
    if target_key == root_key:
        return True
    prefix = root_key if root_key.endswith(os.sep) else (root_key + os.sep)
    if target_key.startswith(prefix):
        return True
    try:
        if os.path.samefile(target_resolved, root_resolved):
            return True
    except OSError:
        pass
    return False


def _workspace_matches_trusted_roots_env(ws_resolved: Path, target_key: str) -> bool:
    raw_roots = os.environ.get("LTS_FLEET_TRUSTED_PLUGIN_ROOTS", "")
    if not raw_roots or not raw_roots.strip():
        return False
    for raw_entry in raw_roots.split(os.pathsep):
        entry = raw_entry.strip()
        if sys.platform == "win32" and len(entry) >= 2 and entry[0] == '"' and entry[-1] == '"':
            entry = entry[1:-1].strip()
        if not entry or _CONTROL_CHAR_RE.search(entry) or "\x00" in entry:
            continue
        if is_unc_or_network_path(entry):
            continue
        exp_entry = _expand_path_str(entry)
        if not exp_entry or _CONTROL_CHAR_RE.search(exp_entry) or "\x00" in exp_entry:
            continue
        if is_unc_or_network_path(exp_entry):
            continue
        entry_p = Path(exp_entry).expanduser()
        if is_unc_or_network_path(entry_p):
            continue
        if not entry_p.is_absolute():
            continue
        if _path_has_link_component(entry_p):
            continue
        try:
            root_res = entry_p.resolve()
        except (OSError, RuntimeError, ValueError):
            continue
        if is_unc_or_network_path(root_res) or _path_has_link_component(root_res):
            continue
        try:
            root_key = _norm_workspace_trust_key(root_res)
        except (OSError, RuntimeError, ValueError):
            continue
        if _is_path_within_trusted_root(ws_resolved, target_key, root_res, root_key):
            return True
    return False


def is_workspace_trusted_for_plugins(workspace_root: Path) -> bool:
    """Return True if workspace plugins are explicitly trusted via `LTS_FLEET_TRUSTED_PLUGIN_ROOTS` or user-global trust registry."""
    raw_ws = os.fspath(workspace_root) if isinstance(workspace_root, os.PathLike) else str(workspace_root or "")
    if not raw_ws or _CONTROL_CHAR_RE.search(raw_ws) or "\x00" in raw_ws:
        return False
    if is_unc_or_network_path(raw_ws):
        return False
    ws_p = Path(raw_ws)
    if is_unc_or_network_path(ws_p):
        return False
    try:
        ws_resolved = ws_p.resolve()
    except (OSError, RuntimeError, ValueError):
        return False
    if is_unc_or_network_path(ws_resolved):
        return False
    try:
        target_key = _norm_workspace_trust_key(ws_resolved)
    except (OSError, RuntimeError, ValueError):
        return False
    if _workspace_matches_trusted_roots_env(ws_resolved, target_key):
        return True
    trust_file = _trusted_plugins_file()
    if is_link_or_junction(trust_file) or is_link_or_junction(trust_file.parent):
        return False
    if not trust_file.is_file():
        return False
    try:
        raw = json.loads(
            trust_file.read_text(encoding="utf-8-sig"),
            parse_constant=_reject_json_constant,
        )
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError):
        return False
    if not isinstance(raw, dict):
        return False
    entries = raw.get("trusted_workspaces")
    if not isinstance(entries, list):
        return False
    for entry in entries:
        if not isinstance(entry, str) or not entry.strip():
            continue
        if is_unc_or_network_path(entry):
            continue
        if os.path.normcase(os.path.normpath(_win_expand_short_names(entry))) == target_key:
            return True
    return False


def trust_workspace_plugins(workspace_root: Path, trusted: bool = True) -> None:
    """Record or revoke plugin trust for `workspace_root` in `~/.lts-fleet/trusted_plugins.json` (mode 0600)."""
    if is_unc_or_network_path(workspace_root):
        raise ValueError(f"Cannot trust UNC/network workspace path: {workspace_root!r}")
    trust_file = _trusted_plugins_file()
    if is_link_or_junction(trust_file.parent) or is_link_or_junction(trust_file):
        raise ValueError(f"Refusing to write through symlink/junction: {trust_file}")
    target_key = _norm_workspace_trust_key(workspace_root)

    if not trust_file.parent.exists():
        trust_file.parent.mkdir(parents=True, exist_ok=True)
        if sys.platform != "win32":
            try:
                os.chmod(trust_file.parent, 0o700)
            except OSError:
                pass
    lock_path = trust_file.with_name(trust_file.name + ".lock")
    with file_lock(lock_path, timeout_sec=5.0, poll_sec=0.02) as have_lock:
        if not have_lock:
            raise TimeoutError(f"Timed out acquiring trusted_plugins lock {lock_path}")
        if is_link_or_junction(trust_file.parent) or is_link_or_junction(trust_file):
            raise ValueError(f"Refusing to write through symlink/junction: {trust_file}")
        existing_entries = []
        extra_meta = {}
        if trust_file.is_file():
            try:
                raw = json.loads(
                    trust_file.read_text(encoding="utf-8-sig"),
                    parse_constant=_reject_json_constant,
                )
                if isinstance(raw, dict):
                    extra_meta = {k: v for k, v in raw.items() if k != "trusted_workspaces"}
                    raw_list = raw.get("trusted_workspaces")
                    if isinstance(raw_list, list):
                        seen = set()
                        for item in raw_list:
                            if isinstance(item, str) and item.strip():
                                nk = os.path.normcase(os.path.normpath(item))
                                if nk not in seen:
                                    seen.add(nk)
                                    existing_entries.append(nk)
            except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError):
                existing_entries = []
                extra_meta = {}
        if trusted:
            if target_key not in existing_entries:
                existing_entries.append(target_key)
        else:
            existing_entries = [e for e in existing_entries if e != target_key]
        payload = {
            **extra_meta,
            "trusted_workspaces": existing_entries,
        }
        atomic_write_text(
            trust_file,
            json.dumps(payload, indent=2, allow_nan=False) + "\n",
            mode=0o600,
        )


def build_clean_subprocess_env(
    base_env: dict[str, str],
    *,
    extra_strip: Iterable[str] = (),
) -> dict[str, str]:
    """Return a clean copy of `base_env` stripping sensitive tokens, API keys, SSH agent vars, and Git auth config."""
    extra_exact = {str(k) for k in extra_strip if k}
    extra_upper = {k.upper() for k in extra_exact}
    is_win = sys.platform == "win32"
    out: dict[str, str] = {}
    for k, v in base_env.items():
        ks = str(k)
        ku = ks.upper()
        if ku in _SENSITIVE_SUBPROCESS_ENV_KEYS_UPPER:
            continue
        if (ku in extra_upper) if is_win else (ks in extra_exact):
            continue
        if _SENSITIVE_ENV_KEY_RE.search(ks):
            continue
        out[ks] = str(v)
    return out


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def _index_to_worker_label(index: int) -> str:
    """Convert 0-based index into Excel-style lowercase worker label: a..z, aa..az, ba..."""
    chars: list[str] = []
    n = index
    while True:
        n, rem = divmod(n, 26)
        chars.append(chr(ord("a") + rem))
        if n == 0:
            break
        n -= 1
    return "".join(reversed(chars))


def default_worker_names(count: int) -> list[str]:
    count = max(1, min(MAX_WORKERS, int(count)))
    return [_index_to_worker_label(i) for i in range(count)]


def is_valid_github_handle(handle: str) -> bool:
    h = (handle or "").strip()
    if h.lower() in _PLACEHOLDER_HANDLES:
        return False
    return bool(_VALID_GH_HANDLE_RE.fullmatch(h))


def normalize_worker_id(worker: str, *, allow_empty: bool = True) -> str:
    """Normalize a worker identifier (stripping solver-/worker- prefixes) and guard against path traversal."""
    w = (worker or "").strip().lower()
    for prefix in ("solver-", "worker-"):
        if w.startswith(prefix):
            w = w[len(prefix) :]
            break
    if not w:
        if allow_empty:
            return ""
        raise ValueError("Worker ID cannot be empty.")
    if ".." in w or "/" in w or "\\" in w or not _VALID_WORKER_RE.fullmatch(w):
        raise ValueError(
            f"Invalid worker ID {worker!r}: must match ^[a-z0-9][a-z0-9_-]*$ with no path separators."
        )
    return w


def is_reserved_worker_id(worker: str) -> bool:
    """Return True if `worker` normalizes to a reserved internal engine ID or submitter*."""
    if not isinstance(worker, str):
        return False
    try:
        w = normalize_worker_id(worker, allow_empty=True)
    except ValueError:
        return False
    if not w:
        return False
    return w in RESERVED_WORKER_IDS or w.startswith("submitter")


def worker_dir_name(worker: str) -> str:
    w = normalize_worker_id(worker, allow_empty=False)
    if w.startswith("submitter"):
        return w
    return f"solver-{w}"


def resolve_console_python(executable: str | None = None) -> str:
    """Return console-capable Python executable (maps Windows `pythonw.exe` to sibling `python.exe`)."""
    exe = str(executable or sys.executable or "python")
    if sys.platform == "win32":
        p = Path(exe)
        if p.name.lower() == "pythonw.exe":
            sibling = p.with_name("python.exe")
            if sibling.is_file():
                return str(sibling)
    return exe


def resolve_windowless_python(executable: str | None = None) -> str:
    """Return windowless Python executable (maps Windows `python.exe` to sibling `pythonw.exe` when safe)."""
    exe = str(executable or sys.executable or "python")
    if sys.platform == "win32":
        p = Path(exe)
        if p.name.lower() == "python.exe":
            sibling = p.with_name("pythonw.exe")
            try:
                if sibling.is_file() and not is_link_or_junction(sibling):
                    return str(sibling)
            except OSError:
                pass
    return exe


def _is_bundle_runtime_layout(raw_exe: str) -> bool:
    """Return True if `raw_exe` sits inside a portable bundle runtime layout without dereferencing symlinks."""
    if not raw_exe:
        return False
    parent = Path(os.path.abspath(raw_exe)).parent
    if parent.name.lower() == "runtime":
        return True
    if parent.name == "bin" and parent.parent.name == "runtime":
        return True
    return False


def is_embedded_bundle_runtime(executable: str | None = None) -> bool:
    """Return True if `executable` (default `sys.executable`) resides in a portable bundle runtime layout."""
    raw_exe = str(sys.executable or "") if executable is None else str(executable or "")
    if executable is None and detect_portable_bin_dir():
        return True
    return _is_bundle_runtime_layout(raw_exe)


def detect_portable_bin_dir() -> str:
    """Return the portable bundle `bin/` directory when running from an embedded bundle runtime, else `""`."""
    raw_exe = sys.executable or ""
    if not _is_bundle_runtime_layout(raw_exe):
        return ""
    try:
        exe = Path(raw_exe).resolve()
    except OSError:
        return ""

    candidates: list[Path] = []
    parent = exe.parent
    # Windows portable bundle: <bundle>/runtime/python.exe
    if parent.name.lower() == "runtime":
        candidates.append(parent.parent / "bin")
    # POSIX portable bundle: <bundle>/runtime/bin/python3* or <bundle>/<App>.app/Contents/Resources/runtime/bin/python3*
    if parent.name == "bin" and parent.parent.name == "runtime":
        runtime_parent = parent.parent.parent
        if (
            runtime_parent.name == "Resources"
            and runtime_parent.parent.name == "Contents"
            and runtime_parent.parent.parent.name.endswith(".app")
        ):
            # Prefer standalone .app bundle shim before in-folder <bundle>/bin.
            candidates.append(runtime_parent / "bin")
            candidates.append(runtime_parent.parent.parent.parent / "bin")
        else:
            candidates.append(runtime_parent / "bin")

    for bin_dir in candidates:
        try:
            if bin_dir.is_dir() and (
                (bin_dir / "lts-fleet").is_file() or (bin_dir / "lts-fleet.cmd").is_file()
            ):
                return str(bin_dir.resolve())
        except OSError:
            continue
    return ""


def ensure_portable_path_in_env(
    env: dict[str, str] | None = None,
    *,
    include_runtime: bool = False,
) -> str:
    """Prepend the portable bundle `bin/` directory (and optionally Windows `runtime/`) to PATH in `env`."""
    bin_dir = detect_portable_bin_dir()
    if not bin_dir:
        return ""
    target = os.environ if env is None else env

    def _path_key(entry: str) -> str:
        if os.name == "nt":
            return os.path.normcase(os.path.normpath(_win_expand_short_names(entry)))
        return entry

    raw_prepend: list[str] = [bin_dir]
    if include_runtime and os.name == "nt":
        raw_exe = sys.executable or ""
        if raw_exe:
            try:
                exe_parent = Path(raw_exe).resolve().parent
                if exe_parent.name.lower() == "runtime" and exe_parent.is_dir():
                    raw_prepend.append(str(exe_parent))
            except OSError:
                pass

    prepend: list[str] = []
    prepend_keys: set[str] = set()
    for entry in raw_prepend:
        if not entry:
            continue
        key = _path_key(entry)
        if key not in prepend_keys:
            prepend_keys.add(key)
            prepend.append(entry)

    if os.name == "nt":
        matching_keys = [k for k in list(target.keys()) if k.upper() == "PATH"]
        path_key = "PATH" if "PATH" in matching_keys else (matching_keys[0] if matching_keys else "PATH")
        raw_chunks = [str(target.get(k) or "") for k in (path_key, *(mk for mk in matching_keys if mk != path_key))]
        if target is not os.environ:
            for mk in matching_keys:
                if mk != path_key:
                    target.pop(mk, None)
        existing_parts = [p for chunk in raw_chunks for p in chunk.split(os.pathsep) if p]
    else:
        path_key = "PATH"
        existing_parts = [p for p in str(target.get(path_key) or "").split(os.pathsep) if p]

    filtered = [p for p in existing_parts if _path_key(p) not in prepend_keys]
    target[path_key] = os.pathsep.join(prepend + filtered)
    return bin_dir


def _raw_config_candidate(explicit: str | Path | None = None) -> tuple[str | None, str]:
    if explicit:
        return (os.fspath(explicit) if isinstance(explicit, os.PathLike) else str(explicit)), "explicit config path"
    env_p = os.environ.get("LTS_FLEET_CONFIG", "").strip()
    if env_p:
        return env_p, "LTS_FLEET_CONFIG"
    return None, ""


def find_config_path(explicit: str | Path | None = None, start_dir: Path | None = None) -> Path:
    raw_cand, label = _raw_config_candidate(explicit)
    if raw_cand is not None:
        if _CONTROL_CHAR_RE.search(raw_cand) or "\x00" in raw_cand:
            raise ValueError(f"{label} contains invalid control characters.")
        if is_unc_or_network_path(raw_cand):
            raise ValueError(f"{label} must not be a UNC or network path: {raw_cand!r}")
        p = Path(raw_cand).expanduser()
        if is_unc_or_network_path(p):
            raise ValueError(f"{label} must not expand to a UNC or network path: {raw_cand!r}")
        if p.exists() and p.is_dir():
            raise ValueError(f"{label} must be a file path, not a directory: {p}")
        return p.resolve()
    cur = (start_dir or Path.cwd()).resolve()
    for candidate in [cur, *cur.parents]:
        p = candidate / "fleet.config.json"
        if p.is_file():
            return p
    return cur / "fleet.config.json"


class FleetPaths:
    """Resolved paths for a single-system fleet workspace."""

    def __init__(self, root: Path):
        self.root = root.resolve()
        self.config_file = self.root / "fleet.config.json"
        self.submit_env = self.root / "submit.env"
        self.oma_root = self.root / "open-math-agents"
        self.fc_root = self.root / "formal-conjectures"
        self.workers_dir = self.root / "workers"
        self.plugins_dir = self.root / "plugins"
        self.claims_dir = self.root / "claims"
        self.bin_dir = self.claims_dir / ".bin"
        self.slots_dir = self.claims_dir / "compile_slots"
        self.remote_slots_dir = self.claims_dir / "remote_compile_slots"
        self.daemons_dir = self.claims_dir / "daemons"
        self.inbox_dir = self.claims_dir / "inbox"
        self.heartbeats_dir = self.claims_dir / "heartbeats"
        self.events_file = self.claims_dir / "events.jsonl"
        self.skip_file = self.claims_dir / "skip_targets.jsonl"
        self.raced_cache_file = self.claims_dir / "raced_cache.jsonl"
        self.attempt_notes_file = self.claims_dir / "attempt_notes.jsonl"
        self.safety_triggers_file = self.claims_dir / "safety_triggers.jsonl"
        self.wedges_dir = self.claims_dir / "wedges"
        self.api_backoff_file = self.claims_dir / "api_backoff.json"
        self.pending_cache_file = self.claims_dir / "pending_cache.json"
        self.profile_snapshot_file = self.claims_dir / "profile_snapshot.json"
        self.points_cache_file = self.claims_dir / "points_cache.json"
        self.paused_flag = self.claims_dir / "PAUSED.flag"
        self.project_paused_flag = self.claims_dir / "PROJECT_PAUSED.flag"
        self.blocked_external_flag = self.claims_dir / "BLOCKED_EXTERNAL.flag"
        self.hygiene_snapshot_file = self.claims_dir / "hygiene_snapshot.json"
        self.overseer_state_file = self.claims_dir / "overseer_state.json"
        self.elastic_submitters_file = self.claims_dir / "elastic_submitters.json"
        self.systematization_ledger_file = self.claims_dir / "systematization_ledger.jsonl"
        self.pool_state_file = self.claims_dir / "pool_state.json"
        self.hybrid_state_file = self.claims_dir / "hybrid_state.json"
        self.armada_bus_file = self.claims_dir / "armada_bus.jsonl"
        self.armada_db_file = self.claims_dir / "armada.db"
        self.armada_spool_dir = self.claims_dir / "armada_spool"
        self.armada_rescue_dir = self.claims_dir / "armada_rescues"
        self.rescue_dir = self.claims_dir / "rescue"
        self.staged_batches_dir = self.claims_dir / "staged_batches"
        self.verify_cache_dir = self.claims_dir / "verify_cache"
        self.atomic_tickets_dir = self.claims_dir / "atomic_tickets"
        self.cooldowns_dir = self.claims_dir / "cooldowns"
        self.lake_build_lock = self.claims_dir / "oma_lake_build.lock"
        self.send_lock = self.claims_dir / "send.lock"
        self.handoff_dir = self.workers_dir / "submitter" / "handoff"
        self.handoff_pending = self.handoff_dir / "pending"
        self.handoff_processing = self.handoff_dir / "processing"
        self.handoff_done = self.handoff_dir / "done"
        self.handoff_raced = self.handoff_dir / "raced"
        self.handoff_failed = self.handoff_dir / "failed"
        self.handoff_results = self.handoff_dir / "results.jsonl"
        self.handoff_done_index = self.handoff_dir / "done_index.txt"
        self.tree_queue = self.workers_dir / ".tree_queue.json"
        self.root_queue = self.workers_dir / ".root_queue.json"
        self.logs_dir = self.root / "logs"
        self.daemon_logs_dir = self.logs_dir / "daemons"
        self.ready_prompts_dir = self.root / "prompts" / "ready"

    def ensure_runtime_dirs(self) -> None:
        for d in (
            self.workers_dir,
            self.claims_dir,
            self.slots_dir,
            self.daemons_dir,
            self.inbox_dir,
            self.heartbeats_dir,
            self.rescue_dir,
            self.wedges_dir,
            self.armada_spool_dir,
            self.armada_rescue_dir,
            self.staged_batches_dir,
            self.verify_cache_dir,
            self.atomic_tickets_dir,
            self.cooldowns_dir,
            self.handoff_pending,
            self.handoff_processing,
            self.handoff_done,
            self.handoff_raced,
            self.handoff_failed,
            self.logs_dir,
            self.daemon_logs_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)

    def worker_base(self, worker: str) -> Path:
        return self.workers_dir / worker_dir_name(worker)

    def worker_oma(self, worker: str) -> Path:
        return self.worker_base(worker) / "open-math-agents"

    def worker_fc(self, worker: str) -> Path:
        return self.worker_base(worker) / "formal-conjectures"

    def worker_scratch(self, worker: str) -> Path:
        return self.worker_base(worker) / "scratch"

    def submitter_base(self, name: str = "submitter") -> Path:
        safe = normalize_worker_id(name, allow_empty=False)
        return self.workers_dir / safe

    def submitter_oma(self, name: str = "submitter") -> Path:
        return self.submitter_base(name) / "open-math-agents"

    def submitter_fc(self, name: str = "submitter") -> Path:
        return self.submitter_base(name) / "formal-conjectures"

    def all_oma_repos(self) -> list[Path]:
        repos: list[Path] = []
        if self.oma_root.is_dir():
            repos.append(self.oma_root)
        if self.workers_dir.is_dir():
            for child in sorted(self.workers_dir.iterdir()):
                cand = child / "open-math-agents"
                if cand.is_dir():
                    repos.append(cand)
        return repos


def normalize_pools(raw_pools: Any) -> list[dict[str, Any]]:
    """Validate and normalize schema_version 2 worker pools with unique worker names across pools."""
    if raw_pools is None:
        raw_pools = [copy.deepcopy(DEFAULT_POOL)]
    if not isinstance(raw_pools, list) or not raw_pools:
        raise ValueError("pools must be a non-empty list of pool objects.")

    seen_pool_names: set[str] = set()
    used_workers: set[str] = set()
    normalized: list[dict[str, Any]] = []
    explicit_all: set[str] = set()

    # First pass: collect explicit worker names so auto-assigned labels never collide
    for idx, item in enumerate(raw_pools):
        if not isinstance(item, dict):
            raise TypeError(f"pools[{idx}] must be an object.")
        ew = item.get("worker_names")
        if ew is not None:
            if not isinstance(ew, list):
                raise TypeError(f"pools[{idx}].worker_names must be a list of strings.")
            for w in ew:
                if not isinstance(w, str):
                    raise TypeError(f"pools[{idx}].worker_names entries must be strings.")
                nw = normalize_worker_id(w, allow_empty=False)
                if is_reserved_worker_id(nw):
                    raise ValueError(f"pools[{idx}] contains reserved worker ID {nw!r}.")
                explicit_all.add(nw)

    auto_cursor = 0

    def _next_auto_label() -> str:
        nonlocal auto_cursor
        while True:
            lbl = _index_to_worker_label(auto_cursor)
            auto_cursor += 1
            if lbl not in used_workers and lbl not in explicit_all and not is_reserved_worker_id(lbl):
                return lbl

    total_workers = 0
    for idx, item in enumerate(raw_pools):
        p = _deep_merge(DEFAULT_POOL, item)
        name = str(p.get("name") or "").strip().lower()
        if not name or not _VALID_POOL_NAME_RE.fullmatch(name):
            raise ValueError(f"pools[{idx}].name {name!r} must match ^[a-z0-9][a-z0-9_-]{{0,63}}$.")
        if name in seen_pool_names:
            raise ValueError(f"Duplicate pool name {name!r}.")
        seen_pool_names.add(name)

        harness = str(p.get("harness") or "antigravity").strip().lower()
        if harness not in VALID_HARNESSES:
            raise ValueError(f"pools[{idx}].harness must be one of {', '.join(VALID_HARNESSES)}, got {harness!r}.")

        try:
            model = validate_pool_model(p.get("model"))
        except ValueError as exc:
            raise ValueError(f"pools[{idx}].model: {exc}") from exc

        effort = str(p.get("effort") or "default").strip().lower() or "default"
        if effort not in VALID_POOL_EFFORTS:
            raise ValueError(
                f"pools[{idx}].effort must be one of {', '.join(VALID_POOL_EFFORTS)}, got {effort!r}."
            )

        tier = str(p.get("tier") or "any").strip().lower()
        if tier not in VALID_POOL_TIERS:
            raise ValueError(f"pools[{idx}].tier must be one of {', '.join(VALID_POOL_TIERS)}, got {tier!r}.")

        quota_pol = str(p.get("on_quota_hit") or "cooldown_and_shift").strip().lower()
        if quota_pol not in VALID_QUOTA_POLICIES:
            raise ValueError(
                f"pools[{idx}].on_quota_hit must be one of {', '.join(VALID_QUOTA_POLICIES)}, got {quota_pol!r}."
            )

        pool_bounds = CONFIG_FIELD_BOUNDS["pools"]
        node_aff = str(p.get("node_affinity") or "any").strip() or "any"
        raw_acct = p.get("account_group", "")
        if raw_acct is None:
            acct_grp = ""
        elif isinstance(raw_acct, str):
            acct_grp = raw_acct.strip().lower()
        else:
            raise TypeError(f"pools[{idx}].account_group must be a string.")
        if acct_grp and not _VALID_ACCOUNT_GROUP_RE.fullmatch(acct_grp):
            raise ValueError(
                f"pools[{idx}].account_group {raw_acct!r} must match ^[a-z0-9][a-z0-9_.:-]{{0,63}}$."
            )

        explicit_wn = item.get("worker_names")
        if explicit_wn is not None:
            norm_names: list[str] = []
            for w in explicit_wn:
                nw = normalize_worker_id(str(w), allow_empty=False)
                if nw in used_workers:
                    raise ValueError(f"Duplicate worker ID {nw!r} across pools.")
                used_workers.add(nw)
                norm_names.append(nw)
            if not norm_names:
                raise ValueError(f"pools[{idx}].worker_names cannot be empty.")
            if "workers" in item:
                raw_w = item["workers"]
                if isinstance(raw_w, bool) or not isinstance(raw_w, int) or raw_w != len(norm_names):
                    raise ValueError(
                        f"pools[{idx}].workers ({raw_w!r}) must match len(worker_names) ({len(norm_names)})."
                    )
            w_count = len(norm_names)
        else:
            workers_lo = int(pool_bounds["workers"]["min"])
            workers_hi = int(pool_bounds["workers"]["max"])
            raw_w = p.get("workers", 4)
            if isinstance(raw_w, bool) or not isinstance(raw_w, int) or raw_w < workers_lo or raw_w > workers_hi:
                raise ValueError(f"pools[{idx}].workers must be an integer between {workers_lo} and {workers_hi}.")
            w_count = raw_w
            norm_names = []
            for _ in range(w_count):
                lbl = _next_auto_label()
                used_workers.add(lbl)
                norm_names.append(lbl)

        total_workers += w_count
        if total_workers > MAX_WORKERS:
            raise ValueError(f"Total workers across all pools ({total_workers}) exceeds maximum ({MAX_WORKERS}).")

        pool_out: dict[str, Any] = {
            "name": name,
            "harness": harness,
            "model": model,
            "effort": effort,
            "workers": w_count,
            "tier": tier,
            "on_quota_hit": quota_pol,
            "node_affinity": node_aff,
            "account_group": acct_grp,
        }
        if explicit_wn is not None:
            pool_out["worker_names"] = norm_names
        else:
            pool_out["worker_names"] = norm_names
        normalized.append(pool_out)
    return normalized


def effective_pool_account_group(pool: dict[str, Any]) -> str:
    """Return explicit pool `account_group` or default `<harness>:default`."""
    explicit = str((pool or {}).get("account_group") or "").strip().lower()
    if explicit:
        return explicit
    harness = str((pool or {}).get("harness") or "antigravity").strip().lower() or "antigravity"
    return f"{harness}:default"


def validate_ssh_remote_dirs(
    mapping: dict[str, Any],
    prefix: str,
    *,
    reject_empty_fc: bool = False,
    fallback_fc_dir: str = "",
) -> None:
    """Validate canonical SSH remote directory fields and reject deprecated `remote_root`."""
    if "remote_root" in mapping:
        raise ValueError(
            f"{prefix}.remote_root is deprecated; configure 'remote_fc_dir' and 'remote_oma_dir' explicitly."
        )
    eff_fallback_fc = fallback_fc_dir.strip() if isinstance(fallback_fc_dir, str) else ""
    for key in ("remote_fc_dir", "remote_oma_dir"):
        if key not in mapping or mapping[key] is None:
            if key == "remote_fc_dir" and reject_empty_fc and key in mapping and not eff_fallback_fc:
                raise ValueError(f"{prefix}.remote_fc_dir must be a non-empty POSIX path.")
            continue
        raw = mapping[key]
        if not isinstance(raw, str):
            raise ValueError(f"{prefix}.{key} must be a string POSIX path.")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
            raise ValueError(f"{prefix}.{key} contains invalid control characters.")
        cleaned = raw.strip()
        if not cleaned:
            if key == "remote_fc_dir" and reject_empty_fc and not eff_fallback_fc:
                raise ValueError(f"{prefix}.remote_fc_dir must be a non-empty POSIX path.")
            mapping[key] = ""
            continue
        if not (cleaned.startswith("/") or cleaned == "~" or cleaned.startswith("~/")):
            raise ValueError(f"{prefix}.{key} must be an absolute POSIX path or '~/...' path.")
        mapping[key] = cleaned


def _validate_backend_mapping(
    mapping: dict[str, Any],
    prefix: str,
    errors: list[str],
    *,
    is_node: bool,
    transport: str,
    fallback_fc_dir: str = "",
) -> None:
    """Validate SSH/HTTP fields in `backend.options` or `backend.nodes[i]` consistently."""
    if transport == "ssh" or (not is_node and mapping.get("host") is not None and str(mapping.get("host")).strip()):
        raw_host = mapping.get("host")
        if is_node or (raw_host is not None and str(raw_host).strip()):
            if not isinstance(raw_host, str) or not raw_host.strip():
                errors.append(f"{prefix}.host must be a non-empty string.")
            else:
                h = raw_host.strip()
                if h.startswith("-"):
                    errors.append(f"{prefix}.host must not start with '-': {h!r}")
                elif any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in h):
                    errors.append(f"{prefix}.host contains invalid whitespace or control characters.")
                elif "@" in h:
                    if h.count("@") != 1:
                        errors.append(f"{prefix}.host contains invalid '@' syntax.")
                    else:
                        u_part, h_part = h.split("@", 1)
                        if not u_part or u_part.startswith("-") or not h_part or h_part.startswith("-"):
                            errors.append(f"{prefix}.host user@host target is invalid.")

    if "user" in mapping and mapping["user"] is not None and mapping["user"] != "":
        u_raw = mapping["user"]
        if not isinstance(u_raw, str):
            errors.append(f"{prefix}.user must be a string.")
        else:
            u = u_raw.strip()
            if u and (u.startswith("-") or "@" in u or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in u)):
                errors.append(f"{prefix}.user contains invalid characters.")

    if "port" in mapping and mapping["port"] is not None and mapping["port"] != "":
        p_raw = mapping["port"]
        if isinstance(p_raw, bool):
            errors.append(f"{prefix}.port must be an integer between 1 and 65535.")
        else:
            try:
                p_num = float(p_raw) if isinstance(p_raw, float) else None
                if p_num is not None and (not math.isfinite(p_num) or not p_num.is_integer()):
                    raise ValueError("non-integer port")
                p_int = int(p_raw)
                if not (1 <= p_int <= 65535):
                    errors.append(f"{prefix}.port must be between 1 and 65535.")
            except (TypeError, ValueError, OverflowError):
                errors.append(f"{prefix}.port must be an integer between 1 and 65535.")

    for key_field in ("identity_file", "ssh_key_path"):
        if key_field in mapping and mapping[key_field] is not None and mapping[key_field] != "":
            kv = mapping[key_field]
            if not isinstance(kv, str):
                errors.append(f"{prefix}.{key_field} must be a string path.")
            elif _CONTROL_CHAR_RE.search(kv):
                errors.append(f"{prefix}.{key_field} contains invalid control characters.")
            else:
                ks = kv.strip()
                if ks.startswith("-"):
                    errors.append(f"{prefix}.{key_field} must not start with '-'.")
                elif ks and (is_unc_or_network_path(ks) or is_unc_or_network_path(_expand_path_str(ks))):
                    errors.append(f"{prefix}.{key_field} must not be a UNC or network path.")

    if "remote_root" in mapping or "remote_fc_dir" in mapping or "remote_oma_dir" in mapping:
        try:
            validate_ssh_remote_dirs(
                dict(mapping),
                prefix,
                reject_empty_fc=(is_node and transport == "ssh"),
                fallback_fc_dir=fallback_fc_dir,
            )
        except ValueError as exc:
            errors.append(str(exc))

    if transport == "http" or ("url" in mapping and mapping["url"] is not None and str(mapping["url"]).strip()):
        raw_url = mapping.get("url")
        if not isinstance(raw_url, str) or not raw_url.strip():
            errors.append(f"{prefix}.url must be a non-empty http(s) URL.")
        else:
            u = raw_url.strip()
            if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in u):
                errors.append(f"{prefix}.url contains invalid whitespace or control characters.")
            else:
                from urllib.parse import urlparse

                parsed_u = urlparse(u)
                scheme_u = parsed_u.scheme.lower()
                host_u = (parsed_u.hostname or "").strip().lower()
                if scheme_u not in ("http", "https") or not host_u:
                    errors.append(f"{prefix}.url must be a valid http(s) URL, got {u!r}.")
                elif is_blocked_metadata_or_link_local_host(host_u):
                    errors.append(f"{prefix}.url refuses link-local or metadata host {host_u!r}.")


def _strip_legacy_cut_keys(data: dict[str, Any]) -> None:
    for k in _LEGACY_CUT_TOP_KEYS:
        data.pop(k, None)
    pools = data.get("pools")
    if isinstance(pools, list):
        for p in pools:
            if isinstance(p, dict):
                for k in _LEGACY_CUT_POOL_KEYS:
                    p.pop(k, None)
    for sec_name, cut_keys in (
        ("resources", _LEGACY_CUT_RESOURCE_KEYS),
        ("hygiene", _LEGACY_CUT_HYGIENE_KEYS),
        ("overseer", _LEGACY_CUT_OVERSEER_KEYS),
    ):
        sec = data.get(sec_name)
        if isinstance(sec, dict):
            for k in cut_keys:
                sec.pop(k, None)


def _merge_three_way(base: dict[str, Any], local: dict[str, Any], disk: dict[str, Any]) -> dict[str, Any]:
    """Merge `local` edits relative to `base` onto `disk`, preserving untouched concurrent disk edits."""
    out = copy.deepcopy(disk)
    all_keys = set(base.keys()) | set(local.keys())
    for k in all_keys:
        in_base = k in base
        in_local = k in local
        if in_local and not in_base:
            out[k] = copy.deepcopy(local[k])
        elif in_base and not in_local:
            if k in out and out[k] == base[k]:
                out.pop(k, None)
        else:
            if local[k] == base[k]:
                continue
            if (
                isinstance(base[k], dict)
                and isinstance(local[k], dict)
                and isinstance(out.get(k), dict)
            ):
                out[k] = _merge_three_way(base[k], local[k], out[k])
            else:
                out[k] = copy.deepcopy(local[k])
    return out


def _is_os_system_dir(path_str: str) -> bool:
    norm = os.path.normcase(os.path.normpath(path_str)).rstrip("\\/")
    if sys.platform == "win32":
        sys_root = os.path.normcase(os.path.normpath(os.environ.get("SystemRoot") or r"C:\Windows")).rstrip("\\/")
        return norm in (
            f"{sys_root}\\system32",
            f"{sys_root}\\syswow64",
            f"{sys_root}\\sysnative",
            sys_root,
        )
    return norm in ("/usr/bin", "/bin", "/usr/sbin", "/sbin")


def _config_backup_path(cfg_path: Path) -> Path:
    return cfg_path.with_name(f"{cfg_path.name}.bak")


def validate_config_data(
    data: dict[str, Any],
    *,
    require_schema_version: bool = False,
    strict_backend_nodes: bool = True,
) -> tuple[list[str], list[str]]:
    """Validate a fleet config dict against `CONFIG_FIELD_BOUNDS`, returning `(errors, warnings)`."""
    errors: list[str] = []
    warnings: list[str] = []
    if not isinstance(data, dict):
        return (["fleet.config.json root must be a JSON object."], [])

    # 1. Schema version & legacy key checks
    if require_schema_version:
        sv = data.get("schema_version")
        if not _is_real_int(sv) or sv != CONFIG_SCHEMA_VERSION:
            errors.append(f"schema_version must be integer {CONFIG_SCHEMA_VERSION}, got {sv!r}.")
    elif "schema_version" in data and data.get("schema_version") is not None:
        sv = data.get("schema_version")
        if not _is_real_int(sv) or sv != CONFIG_SCHEMA_VERSION:
            errors.append(f"schema_version must be integer {CONFIG_SCHEMA_VERSION}, got {sv!r}.")

    legacy_present = [k for k in _LEGACY_V1_KEYS if k in data]
    if legacy_present:
        errors.append(
            f"Legacy v1 config key(s) {legacy_present} are disallowed in schema_version {CONFIG_SCHEMA_VERSION}."
        )

    # 2. Top-level identity & aggressiveness
    if "github_handle" in data:
        raw_gh = data.get("github_handle", "")
        if not isinstance(raw_gh, str):
            errors.append("github_handle must be a string.")
        else:
            gh = raw_gh.strip()
            if not gh:
                warnings.append("github_handle is empty (required before submitting to lefttosolve.com).")
            elif gh.lower() in _PLACEHOLDER_HANDLES:
                warnings.append("github_handle is set to an unconfigured placeholder (set before submitting to lefttosolve.com).")
            elif not is_valid_github_handle(gh):
                errors.append(f"github_handle {gh!r} is not a valid GitHub handle.")
    elif require_schema_version:
        warnings.append("github_handle is empty (required before submitting to lefttosolve.com).")

    if "workspace_dir" in data and data.get("workspace_dir") is not None:
        ws_val = data.get("workspace_dir")
        if not isinstance(ws_val, (str, os.PathLike)):
            errors.append("workspace_dir must be a string path.")
        elif isinstance(ws_val, str) and _CONTROL_CHAR_RE.search(ws_val):
            errors.append("workspace_dir contains invalid control characters.")

    agg = data.get("aggressiveness", "balanced")
    if not isinstance(agg, str) or agg.strip().lower() not in VALID_AGGRESSIVENESS:
        errors.append(
            f"aggressiveness must be one of {', '.join(VALID_AGGRESSIVENESS)}, got {agg!r}."
        )

    # 3. Worker pools
    validated_pools: list[dict[str, Any]] = []
    if "pools" in data or require_schema_version:
        raw_pools = data.get("pools")
        if not isinstance(raw_pools, list) or not raw_pools:
            errors.append("pools must be a non-empty list of pool objects.")
        else:
            try:
                validated_pools = normalize_pools(raw_pools)
            except (ValueError, TypeError, OverflowError) as exc:
                errors.append(f"pools: {exc}")
            else:
                total_w = sum(int(p.get("workers", 0)) for p in validated_pools)
                if total_w > SERVER_LEASE_CAP:
                    warnings.append(
                        f"Total pool workers ({total_w}) exceeds server lease cap ({SERVER_LEASE_CAP}); "
                        "extra workers will operate lease-free."
                    )

    # 4. Bounded declarative sections
    for section, fields in CONFIG_FIELD_BOUNDS.items():
        if section == "pools":
            continue
        if section not in data:
            if require_schema_version and section not in OPTIONAL_CONFIG_SECTIONS:
                errors.append(f"{section} must be a JSON object.")
            continue
        sec = data.get(section)
        if not isinstance(sec, dict):
            errors.append(f"{section} must be a JSON object.")
            continue
        for field, spec in fields.items():
            if field not in sec:
                continue
            val = sec[field]
            if spec.get("allow_none") and val is None:
                continue
            if spec.get("allow_auto") and isinstance(val, str) and val.strip().lower() == "auto":
                continue
            ftype = spec["type"]
            label = f"{section}.{field}"
            if ftype == "bool":
                if not isinstance(val, bool):
                    errors.append(f"{label} must be a boolean, got {val!r}.")
            elif ftype == "enum":
                choices = spec["choices"]
                if not isinstance(val, str) or val.strip().lower() not in choices:
                    errors.append(f"{label} must be one of {', '.join(choices)}, got {val!r}.")
            elif ftype == "str":
                if not isinstance(val, str):
                    errors.append(f"{label} must be a string, got {val!r}.")
                elif _CONTROL_CHAR_RE.search(val):
                    errors.append(f"{label} contains invalid control characters.")
                elif spec.get("non_empty") and not val.strip():
                    errors.append(f"{label} must be a non-empty string.")
            elif ftype == "str_list":
                if not isinstance(val, list):
                    errors.append(f"{label} must be a list of non-empty strings, got {val!r}.")
                else:
                    for idx, item in enumerate(val):
                        if not isinstance(item, str) or not item.strip():
                            errors.append(f"{label}[{idx}] must be a non-empty string.")
                        elif _CONTROL_CHAR_RE.search(item):
                            errors.append(f"{label}[{idx}] contains invalid control characters.")
            elif ftype == "int":
                lo = spec.get("min")
                hi = spec.get("max")
                if not _is_real_int(val):
                    prefix = "'auto' or " if spec.get("allow_auto") else ""
                    errors.append(f"{label} must be {prefix}an integer between {lo} and {hi}, got {val!r}.")
                elif (lo is not None and val < lo) or (hi is not None and val > hi):
                    errors.append(f"{label} must be between {lo} and {hi}, got {val!r}.")
            elif ftype == "num":
                fv = _safe_finite_float(val)
                lo = spec.get("min")
                hi = spec.get("max")
                lo_excl = bool(spec.get("min_exclusive"))
                if fv is None:
                    prefix = "'auto' or " if spec.get("allow_auto") else ""
                    errors.append(f"{label} must be {prefix}a finite number, got {val!r}.")
                elif (
                    (lo is not None and (fv <= lo if lo_excl else fv < lo))
                    or (hi is not None and fv > hi)
                ):
                    lo_op = ">" if lo_excl else ">="
                    errors.append(f"{label} must be {lo_op} {lo} and <= {hi}, got {val!r}.")

    # 5. Cross-field & special-section checks
    armada_sec = data.get("armada")
    if isinstance(armada_sec, dict):
        coord_raw = armada_sec.get("coordinator_url", "")
        if isinstance(coord_raw, str) and coord_raw.strip():
            coord_url = coord_raw.strip()
            if _CONTROL_CHAR_RE.search(coord_url):
                errors.append("armada.coordinator_url contains invalid control characters.")
            else:
                import ipaddress
                from urllib.parse import urlparse

                parsed_coord = urlparse(coord_url)
                scheme = parsed_coord.scheme.lower()
                host = (parsed_coord.hostname or "").strip().lower()
                allow_http = bool(armada_sec.get("allow_insecure_http", False))
                if scheme not in ("http", "https") or not host:
                    errors.append(
                        f"armada.coordinator_url must be a valid http(s) URL, got {coord_url!r}."
                    )
                elif is_blocked_metadata_or_link_local_host(host):
                    errors.append(
                        f"armada.coordinator_url refuses link-local or metadata host {host!r}."
                    )
                elif scheme == "http" and not allow_http:
                    if not is_loopback_host(host):
                        errors.append(
                            f"armada.coordinator_url requires https:// for non-loopback host {host!r} "
                            "(or explicitly set armada.allow_insecure_http=true)."
                        )

    sub_sec = data.get("submission")
    if isinstance(sub_sec, dict):
        ssh_kp = sub_sec.get("ssh_key_path")
        if isinstance(ssh_kp, str) and ssh_kp.strip():
            raw_kp = ssh_kp.strip()
            exp_kp = _expand_path_str(raw_kp)
            if is_unc_or_network_path(raw_kp) or is_unc_or_network_path(exp_kp):
                errors.append("submission.ssh_key_path must not be a UNC or network path.")

    res = data.get("resources")
    lean_mem_explicit: int | None = None
    if isinstance(res, dict):
        lm = res.get("lean_memory_mb")
        if _is_real_int(lm) and 2048 <= lm <= 262144:
            lean_mem_explicit = lm
    if lean_mem_explicit is not None and lean_mem_explicit > CI_MEMORY_CEILING_MB:
        warnings.append(
            f"DOWNSTREAM_LIMIT_PARITY: resources.lean_memory_mb ({lean_mem_explicit} MB) "
            f"exceeds CI memory ceiling ({CI_MEMORY_CEILING_MB} MB)."
        )

    disc = data.get("discovery")
    if isinstance(disc, dict):
        md = disc.get("max_depth", 3)
        bd = disc.get("block_depth_gte", 4)
        if _is_real_int(md) and _is_real_int(bd) and bd <= md:
            errors.append(
                f"discovery.block_depth_gte ({bd}) must be strictly greater than discovery.max_depth ({md})."
            )

    hyg = data.get("hygiene")
    if isinstance(hyg, dict):
        iv_f = _safe_finite_float(hyg.get("interval_sec"))
        if iv_f is not None and 5.0 <= iv_f < 15.0:
            warnings.append(f"hygiene.interval_sec ({hyg['interval_sec']}s) is very aggressive (< 15s).")

    ov = data.get("overseer")
    if isinstance(ov, dict):
        cw_f = _safe_finite_float(ov.get("claim_warn_minutes", 20))
        cs_f = _safe_finite_float(ov.get("claim_stale_minutes", 60))
        if cw_f is not None and cs_f is not None and cs_f < cw_f:
            errors.append(
                f"overseer.claim_stale_minutes ({ov.get('claim_stale_minutes')}) must be >= overseer.claim_warn_minutes ({ov.get('claim_warn_minutes')})."
            )
        mpb = ov.get("max_proof_bytes", DEFAULT_MAX_PROOF_BYTES)
        if _is_real_int(mpb) and mpb > DEFAULT_MAX_PROOF_BYTES:
            warnings.append(
                f"overseer.max_proof_bytes ({mpb}) exceeds upstream default {DEFAULT_MAX_PROOF_BYTES} bytes (1,850 KiB)."
            )
        if "transient_skip_reason_patterns" in ov:
            tpat = ov.get("transient_skip_reason_patterns")
            if not isinstance(tpat, list):
                errors.append("overseer.transient_skip_reason_patterns must be a list of regex strings.")
            elif len(tpat) > _MAX_SKIP_REASON_PATTERNS:
                errors.append(
                    f"overseer.transient_skip_reason_patterns supports at most {_MAX_SKIP_REASON_PATTERNS} patterns (got {len(tpat)})."
                )
            else:
                for idx, pat in enumerate(tpat):
                    if not isinstance(pat, str) or not pat.strip():
                        errors.append(f"overseer.transient_skip_reason_patterns[{idx}] must be a non-empty string.")
                    elif len(pat) > _MAX_SKIP_REASON_PATTERN_LEN:
                        errors.append(
                            f"overseer.transient_skip_reason_patterns[{idx}] exceeds max length {_MAX_SKIP_REASON_PATTERN_LEN}."
                        )
                    elif has_nested_quantifier(pat):
                        errors.append(
                            f"overseer.transient_skip_reason_patterns[{idx}] contains ReDoS-prone nested/alternating quantifiers."
                        )
                    else:
                        try:
                            re.compile(pat)
                        except re.error as exc:
                            errors.append(f"overseer.transient_skip_reason_patterns[{idx}] invalid regex: {exc}")
        if "external_blocker" in ov and ov.get("external_blocker") is not None:
            eb = ov.get("external_blocker")
            if not isinstance(eb, dict):
                errors.append("overseer.external_blocker must be a JSON object.")
            else:
                pc = eb.get("probe_cmd", "")
                if isinstance(pc, str):
                    if pc:
                        if not pc.strip():
                            errors.append(
                                "overseer.external_blocker.probe_cmd must be empty (disabled) or a non-empty command string."
                            )
                        elif _CONTROL_CHAR_RE.search(pc):
                            errors.append(
                                "overseer.external_blocker.probe_cmd contains invalid control characters."
                            )
                        else:
                            use_posix = (os.name != "nt") and not bool(re.search(r"[A-Za-z]:\\", pc))
                            try:
                                parts = shlex.split(pc, posix=use_posix)
                            except ValueError as exc:
                                errors.append(
                                    f"overseer.external_blocker.probe_cmd invalid shell quoting: {exc}"
                                )
                            else:
                                if not parts or any(not p.strip() for p in parts):
                                    errors.append(
                                        "overseer.external_blocker.probe_cmd must contain at least one non-empty token."
                                    )
                elif isinstance(pc, list):
                    for idx, tok in enumerate(pc):
                        if not isinstance(tok, str) or not tok.strip() or "\x00" in tok:
                            errors.append(
                                f"overseer.external_blocker.probe_cmd[{idx}] must be a non-empty string without NUL bytes."
                            )
                else:
                    errors.append("overseer.external_blocker.probe_cmd must be a string or list of strings.")
                wf = eb.get("watch_files", [])
                if not isinstance(wf, list) or not all(isinstance(x, str) for x in wf):
                    errors.append("overseer.external_blocker.watch_files must be a list of file path strings.")
                mbh_val = eb.get("max_blocked_hours_before_recheck", 4.0)
                mbh_f = _safe_finite_float(mbh_val)
                if mbh_f is None or not (0.0 < mbh_f <= 168.0):
                    errors.append(
                        f"overseer.external_blocker.max_blocked_hours_before_recheck must be > 0 and <= 168, got {mbh_val!r}."
                    )
                if "probe_interval_sec" in eb:
                    pi_val = eb.get("probe_interval_sec")
                    pi_f = _safe_finite_float(pi_val)
                    if pi_f is None or not (10.0 <= pi_f <= 86400.0):
                        errors.append(
                            f"overseer.external_blocker.probe_interval_sec must be a finite number between 10 and 86400, got {pi_val!r}."
                        )
        if str(ov.get("nudge_command_template") or "").strip():
            warnings.append(
                "overseer.nudge_command_template is deprecated and disabled; migrate to overseer.nudge_command_argv."
            )
        if "nudge_command_argv" in ov:
            argv = ov.get("nudge_command_argv")
            if not isinstance(argv, list) or any(
                not isinstance(tok, str) or not tok.strip() or "\x00" in tok for tok in argv
            ):
                errors.append("overseer.nudge_command_argv must be a list of non-empty strings without NUL bytes.")
        for map_key in ("models", "critic_models"):
            if map_key in ov and ov.get(map_key) is not None:
                mp = ov.get(map_key)
                if not isinstance(mp, dict):
                    errors.append(f"overseer.{map_key} must be a JSON object.")
                elif len(mp) > 16:
                    errors.append(f"overseer.{map_key} supports at most 16 entries (got {len(mp)}).")
                else:
                    for hk, mv in mp.items():
                        if not isinstance(hk, str) or not hk.strip() or hk.strip().lower() != hk.strip():
                            errors.append(f"overseer.{map_key} key {hk!r} must be a non-empty lowercase harness name.")
                            continue
                        try:
                            validate_pool_model(mv)
                        except ValueError as exc:
                            errors.append(f"overseer.{map_key}.{hk}: {exc}")
        for map_key in ("efforts", "critic_efforts"):
            if map_key in ov and ov.get(map_key) is not None:
                ep = ov.get(map_key)
                if not isinstance(ep, dict):
                    errors.append(f"overseer.{map_key} must be a JSON object.")
                elif len(ep) > 16:
                    errors.append(f"overseer.{map_key} supports at most 16 entries (got {len(ep)}).")
                else:
                    for hk, ev in ep.items():
                        if not isinstance(hk, str) or not hk.strip() or hk.strip().lower() != hk.strip():
                            errors.append(f"overseer.{map_key} key {hk!r} must be a non-empty lowercase harness name.")
                            continue
                        if not isinstance(ev, str) or ev.strip().lower() not in VALID_POOL_EFFORTS:
                            errors.append(
                                f"overseer.{map_key}.{hk} must be one of {', '.join(VALID_POOL_EFFORTS)}, got {ev!r}."
                            )

    # 6. Backend & tools sections
    node_ids_and_tags: set[str] = set()
    if "backend" in data or require_schema_version:
        bcfg = data.get("backend")
        if not isinstance(bcfg, dict):
            errors.append("backend must be a JSON object.")
        else:
            provider_raw = bcfg.get("provider", "local")
            if not isinstance(provider_raw, str):
                errors.append(f"backend.provider must be a string, got {provider_raw!r}.")
                provider = ""
            else:
                provider = provider_raw.strip()
            if isinstance(provider_raw, str) and not provider:
                errors.append("backend.provider cannot be empty.")
            elif (
                provider
                and provider.lower() not in ("local", "ssh", "http", "hybrid")
                and not _PROVIDER_SPEC_RE.fullmatch(provider)
            ):
                errors.append(
                    f"backend.provider {provider!r} must be 'local', 'ssh', 'http', 'hybrid', or 'package.module:ClassName'."
                )
            if "fallback_local" in bcfg and not isinstance(bcfg["fallback_local"], bool):
                errors.append(f"backend.fallback_local must be a boolean, got {bcfg['fallback_local']!r}.")
            opts = bcfg.get("options", {})
            if not isinstance(opts, dict):
                errors.append("backend.options must be a JSON object.")
                opts = {}
            else:
                if "fallback_local" in opts and not isinstance(opts["fallback_local"], bool):
                    errors.append(
                        f"backend.options.fallback_local must be a boolean, got {opts['fallback_local']!r}."
                    )
                opt_errs: list[str] = []
                _validate_backend_mapping(opts, "backend.options", opt_errs, is_node=False, transport="")
                if strict_backend_nodes:
                    errors.extend(opt_errs)
                else:
                    warnings.extend(opt_errs)
            nodes = bcfg.get("nodes")
            if nodes is not None:
                if not isinstance(nodes, list):
                    errors.append("backend.nodes must be a list of node objects.")
                else:
                    seen_nids: set[str] = set()
                    transports_seen: set[str] = set()
                    fallback_fc = str(opts.get("remote_fc_dir") or "")
                    for idx, node in enumerate(nodes):
                        if not isinstance(node, dict):
                            errors.append(f"backend.nodes[{idx}] must be an object.")
                            continue
                        nid = str(node.get("id") or "").strip()
                        if not nid:
                            errors.append(f"backend.nodes[{idx}].id cannot be empty.")
                        elif nid in seen_nids:
                            errors.append(f"Duplicate backend node id {nid!r}.")
                        else:
                            seen_nids.add(nid)
                            node_ids_and_tags.add(nid)
                        tr = str(node.get("transport") or "").strip().lower()
                        if tr not in _VALID_TRANSPORTS:
                            errors.append(
                                f"backend.nodes[{idx}].transport must be one of {sorted(_VALID_TRANSPORTS)}, got {tr!r}."
                            )
                        else:
                            transports_seen.add(tr)
                            node_errs: list[str] = []
                            _validate_backend_mapping(
                                node,
                                f"backend.nodes[{idx}]",
                                node_errs,
                                is_node=True,
                                transport=tr,
                                fallback_fc_dir=fallback_fc,
                            )
                            if strict_backend_nodes:
                                errors.extend(node_errs)
                            else:
                                warnings.extend(node_errs)
                        tags = node.get("tags", [])
                        if not isinstance(tags, list) or any(not isinstance(t, str) or not t.strip() for t in tags):
                            errors.append(f"backend.nodes[{idx}].tags must be a list of non-empty strings.")
                        else:
                            for t in tags:
                                node_ids_and_tags.add(t.strip())
                    prov_low = provider.lower()
                    if prov_low in ("ssh", "http") and prov_low not in transports_seen and not opts:
                        warnings.append(
                            f"backend.provider is {prov_low!r} but no {prov_low!r} node or backend.options entry is configured."
                        )
                    if prov_low == "hybrid" and not (transports_seen & {"ssh", "http"}) and not opts:
                        warnings.append(
                            "backend.provider is 'hybrid' but no remote ('ssh' or 'http') node is configured."
                        )

    if node_ids_and_tags and validated_pools:
        for p in validated_pools:
            aff = str(p.get("node_affinity") or "any").strip()
            if aff and aff != "any" and aff not in node_ids_and_tags:
                warnings.append(
                    f"Pool {p['name']!r} has node_affinity={aff!r} which does not match any backend node id or tag."
                )

    if "tools" in data or require_schema_version:
        tools = data.get("tools")
        if not isinstance(tools, dict):
            errors.append("tools must be a JSON object.")
        else:
            for tk in ("elan_home", "git_bin", "gh_bin", "curl_bin", "bash_bin"):
                if tk in tools and tools[tk] is not None:
                    tv = tools[tk]
                    if not isinstance(tv, str):
                        errors.append(f"tools.{tk} must be a string, got {tv!r}.")
                    elif _CONTROL_CHAR_RE.search(tv):
                        errors.append(f"tools.{tk} contains invalid control characters.")
                    elif tv.strip():
                        raw_tv = tv.strip()
                        exp_tv = _expand_path_str(raw_tv)
                        if is_unc_or_network_path(raw_tv) or is_unc_or_network_path(exp_tv):
                            errors.append(f"tools.{tk} must not be a UNC or network path.")
                        elif (os.sep in exp_tv or "/" in exp_tv) and not Path(exp_tv).expanduser().is_absolute():
                            errors.append(f"tools.{tk} relative path with separators is not allowed: {raw_tv!r}.")

    return (errors, warnings)


def is_v1_config_dict(raw: Any) -> bool:
    """Return True if `raw` is a legacy v1 config dict (`schema_version == 1` or legacy top-level keys)."""
    if not isinstance(raw, dict):
        return False
    sv = raw.get("schema_version")
    if _is_real_int(sv) and sv == 1:
        return True
    return any(k in raw for k in _LEGACY_V1_KEYS)


def migrate_v1_config_dict(raw: dict[str, Any]) -> dict[str, Any]:
    """Deterministically migrate a v1 config dict to validated schema_version 2."""
    if not isinstance(raw, dict):
        raise TypeError("v1 config root must be a JSON object")
    if not is_v1_config_dict(raw):
        raise ValueError("Input config dict is not a v1 configuration.")

    migrated = copy.deepcopy(raw)
    has_wc = "worker_count" in migrated
    has_wn = "worker_names" in migrated
    has_sc = "submitter_count" in migrated
    legacy_wc = migrated.pop("worker_count", None)
    legacy_wn = migrated.pop("worker_names", None)
    legacy_sc = migrated.pop("submitter_count", None)

    raw_pools = migrated.get("pools")
    if isinstance(raw_pools, list) and len(raw_pools) > 0:
        pass
    elif raw_pools is not None and not isinstance(raw_pools, list):
        raise TypeError("pools must be a list of pool objects.")
    else:
        pool0 = copy.deepcopy(DEFAULT_POOL)
        if has_wn and legacy_wn is not None:
            if not isinstance(legacy_wn, list) or not legacy_wn:
                raise ValueError("Legacy worker_names must be a non-empty list of strings.")
            norm_names: list[str] = []
            for w in legacy_wn:
                if not isinstance(w, str):
                    raise TypeError("Legacy worker_names entries must be strings.")
                norm_names.append(normalize_worker_id(w, allow_empty=False))
            pool0["worker_names"] = norm_names
            pool0["workers"] = len(norm_names)
        elif has_wc and legacy_wc is not None:
            if not _is_real_int(legacy_wc) or legacy_wc < 1 or legacy_wc > MAX_WORKERS:
                raise ValueError(f"Legacy worker_count must be an integer between 1 and {MAX_WORKERS}.")
            pool0["workers"] = legacy_wc
        migrated["pools"] = [pool0]

    if has_sc and legacy_sc is not None:
        sub = migrated.get("submission")
        if sub is None:
            sub = {}
        elif not isinstance(sub, dict):
            raise TypeError("submission must be an object.")
        if "submitters" not in sub:
            sub["submitters"] = legacy_sc
        migrated["submission"] = sub

    migrated["schema_version"] = CONFIG_SCHEMA_VERSION
    return FleetConfig._normalize_data(migrated)


class _UntrustedWorkspaceRedirectError(ValueError):
    """Raised when an untrusted fleet.config.json redirects workspace_dir to another directory."""


class FleetConfig:
    """Loaded fleet configuration (schema_version 2) paired with resolved workspace paths."""

    @staticmethod
    def _normalize_data_with_warnings(raw: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
        if not isinstance(raw, dict):
            raise TypeError("fleet.config.json root must be a JSON object")
        legacy_keys = [k for k in _LEGACY_V1_KEYS if k in raw]
        if legacy_keys:
            raise ValueError(
                f"Legacy v1 config key(s) {legacy_keys} are not supported in schema_version {CONFIG_SCHEMA_VERSION}. "
                "Use `pools` and `submission.submitters` (run `lts-fleet init` to migrate a v1 config)."
            )
        if raw and "schema_version" not in raw:
            raise ValueError(
                f"Missing required schema_version in fleet.config.json; expected {CONFIG_SCHEMA_VERSION}."
            )
        sv = raw.get("schema_version")
        if sv is not None and (not _is_real_int(sv) or sv != CONFIG_SCHEMA_VERSION):
            raise ValueError(f"Unsupported schema_version {sv!r}; expected {CONFIG_SCHEMA_VERSION}.")

        for key, default_val in DEFAULT_CONFIG.items():
            if isinstance(default_val, dict) and key in raw and not isinstance(raw[key], dict):
                raise TypeError(f"{key} must be an object")

        merged = _deep_merge(DEFAULT_CONFIG, raw)
        _strip_legacy_cut_keys(merged)
        merged["schema_version"] = CONFIG_SCHEMA_VERSION
        merged["pools"] = normalize_pools(raw.get("pools"))
        _strip_legacy_cut_keys(merged)

        errors, warnings = validate_config_data(
            merged,
            require_schema_version=False,
            strict_backend_nodes=False,
        )
        if errors:
            raise ValueError("; ".join(errors))
        return merged, warnings

    @staticmethod
    def _normalize_data(raw: dict[str, Any]) -> dict[str, Any]:
        merged, _warnings = FleetConfig._normalize_data_with_warnings(raw)
        return merged

    def _enforce_workspace_redirect_policy(self, ws_resolved: Path) -> None:
        cfg_parent = self.config_path.parent.resolve()
        if _norm_workspace_trust_key(ws_resolved) != _norm_workspace_trust_key(cfg_parent):
            if not is_workspace_trusted_for_plugins(cfg_parent):
                raise _UntrustedWorkspaceRedirectError(
                    "Untrusted fleet.config.json cannot redirect workspace_dir to another directory"
                )

    def _resolve_workspace_path(self, data: dict[str, Any]) -> Path:
        ws_val = data.get("workspace_dir")
        if ws_val is not None and not isinstance(ws_val, (str, os.PathLike)):
            raise TypeError("workspace_dir must be a string path")
        ws_raw = os.fspath(ws_val) if isinstance(ws_val, os.PathLike) else str(ws_val or ".").strip()
        if not ws_raw:
            ws_raw = "."
        if _CONTROL_CHAR_RE.search(ws_raw) or "\x00" in ws_raw:
            raise ValueError("workspace_dir contains invalid control characters.")
        if is_unc_or_network_path(ws_raw):
            raise ValueError(f"workspace_dir must not be a UNC or network path: {ws_raw!r}")
        ws_exp = _expand_path_str(ws_raw)
        if is_unc_or_network_path(ws_exp):
            raise ValueError(f"workspace_dir must not expand to a UNC or network path: {ws_raw!r}")
        ws = Path(ws_exp).expanduser()
        if is_unc_or_network_path(ws):
            raise ValueError(f"workspace_dir must not expand to a UNC or network path: {ws_raw!r}")
        if not ws.is_absolute():
            ws = self.config_path.parent / ws
        if is_link_or_junction(ws):
            raise ValueError(f"workspace_dir must not be a symlink or junction: {ws}")
        ws_resolved = ws.resolve()
        self._enforce_workspace_redirect_policy(ws_resolved)
        return ws_resolved

    def is_trusted_for_plugins(self) -> bool:
        """Return True iff both `config_path.parent` and `paths.root` are trusted for plugins."""
        with self._lock:
            cfg_parent = self.config_path.parent
            ws_root = self.paths.root
        return is_workspace_trusted_for_plugins(cfg_parent) and is_workspace_trusted_for_plugins(ws_root)

    def __init__(self, data: dict[str, Any], config_path: Path, *, load_error: str = ""):
        raw = data if isinstance(data, dict) else {}
        self._lock = threading.RLock()
        self._tool_bin_cache: dict[tuple[Any, ...], str | None] = {}
        self._elan_cache: dict[tuple[Any, ...], tuple[str | None, list[str]]] = {}
        self.config_path = config_path.resolve()
        if "workspace_dir" in raw and isinstance(raw.get("workspace_dir"), (str, os.PathLike)):
            try:
                self._resolve_workspace_path(raw)
            except _UntrustedWorkspaceRedirectError:
                raise
            except (ValueError, TypeError, OSError, RuntimeError):
                pass
        normalized, warnings = self._normalize_data_with_warnings(raw)
        self.data = normalized
        self.config_warnings: list[str] = warnings
        self._loaded_data_snapshot: dict[str, Any] = copy.deepcopy(normalized)
        self.load_error = load_error
        self.last_backup_written: bool = False
        self.last_shims_changed: bool = False
        self.paths = FleetPaths(self._resolve_workspace_path(self.data))
        self._stat_key: tuple[int, int, int] | None = self._read_stat_key()

    def _read_stat_key(self) -> tuple[int, int, int] | None:
        if is_unc_or_network_path(self.config_path) or is_link_or_junction(self.config_path):
            return None
        try:
            st = os.lstat(self.config_path)
            return (st.st_mtime_ns, st.st_size, st.st_ino)
        except OSError:
            return None

    def reload_if_changed(self) -> bool:
        """Reload `self.data` in-place when `self.config_path` stat changed and parses cleanly."""
        with self._lock:
            if is_unc_or_network_path(self.config_path) or is_link_or_junction(self.config_path):
                return False
            stat_key = self._read_stat_key()
            if stat_key is None or stat_key == self._stat_key:
                return False
            try:
                raw = json.loads(
                    self.config_path.read_text(encoding="utf-8-sig"),
                    parse_constant=_reject_json_constant,
                )
                if not isinstance(raw, dict):
                    return False
                if "workspace_dir" in raw and isinstance(raw.get("workspace_dir"), (str, os.PathLike)):
                    try:
                        self._resolve_workspace_path(raw)
                    except _UntrustedWorkspaceRedirectError:
                        raise
                    except (ValueError, TypeError, OSError, RuntimeError):
                        pass
                normalized, warnings = self._normalize_data_with_warnings(raw)
                ws = self._resolve_workspace_path(normalized)
            except _UntrustedWorkspaceRedirectError:
                raise
            except (json.JSONDecodeError, OSError, UnicodeDecodeError, ValueError, TypeError):
                return False
            self.data = normalized
            self.config_warnings = warnings
            self._loaded_data_snapshot = copy.deepcopy(normalized)
            self.load_error = ""
            self._tool_bin_cache.clear()
            self._elan_cache.clear()
            if ws != self.paths.root:
                self.paths = FleetPaths(ws)
            self._stat_key = stat_key
            return True

    @classmethod
    def load(
        cls,
        explicit_path: str | Path | None = None,
        start_dir: Path | None = None,
        *,
        allow_corrupt: bool = False,
        allow_backup_recovery: bool = False,
    ) -> "FleetConfig":
        raw_cand, label = _raw_config_candidate(explicit_path)
        if raw_cand is not None:
            if _CONTROL_CHAR_RE.search(raw_cand) or "\x00" in raw_cand:
                raise ValueError(f"{label} contains invalid control characters.")
            if is_unc_or_network_path(raw_cand):
                raise ValueError(f"{label} must not be a UNC or network path: {raw_cand!r}")
            raw_p = Path(raw_cand).expanduser()
            if is_unc_or_network_path(raw_p):
                raise ValueError(f"{label} must not expand to a UNC or network path: {raw_cand!r}")
            if is_link_or_junction(raw_p):
                raise ValueError(f"Refusing to load symlink/junction config file: {raw_p}")
        cfg_path = find_config_path(explicit_path, start_dir)
        if is_unc_or_network_path(cfg_path):
            raise ValueError(f"Refusing to load UNC/network config path: {cfg_path}")
        if is_link_or_junction(cfg_path):
            raise ValueError(f"Refusing to load symlink/junction config file: {cfg_path}")
        load_error = ""
        if cfg_path.is_file():
            try:
                raw = json.loads(
                    cfg_path.read_text(encoding="utf-8-sig"),
                    parse_constant=_reject_json_constant,
                )
                if not isinstance(raw, dict):
                    raise ValueError("fleet.config.json root must be a JSON object")
                return cls(raw, cfg_path, load_error=load_error)
            except _UntrustedWorkspaceRedirectError:
                raise
            except (json.JSONDecodeError, OSError, UnicodeDecodeError, ValueError, TypeError) as exc:
                if allow_backup_recovery:
                    bak = _config_backup_path(cfg_path)
                    if (
                        not is_unc_or_network_path(bak)
                        and not is_link_or_junction(bak)
                        and bak.is_file()
                    ):
                        try:
                            bak_raw = json.loads(
                                bak.read_text(encoding="utf-8-sig"),
                                parse_constant=_reject_json_constant,
                            )
                            if not isinstance(bak_raw, dict):
                                raise ValueError(f"{bak.name} root must be a JSON object")
                            load_error = f"Corrupt {cfg_path.name} ({exc}); recovered from {bak.name}"
                            return cls(bak_raw, cfg_path, load_error=load_error)
                        except _UntrustedWorkspaceRedirectError:
                            raise
                        except (json.JSONDecodeError, OSError, UnicodeDecodeError, ValueError, TypeError):
                            pass
                if not allow_corrupt:
                    raise ValueError(
                        f"Could not parse {cfg_path}: {exc}. Fix the JSON or re-run `lts-fleet init`."
                    ) from exc
                load_error = f"Corrupt {cfg_path.name}: {exc}"
                return cls({}, cfg_path, load_error=load_error)
        return cls({}, cfg_path, load_error=load_error)

    def save(
        self,
        *,
        expected_stat_key: tuple[int, int, int] | None = None,
        merge_changed_keys: bool = False,
    ) -> None:
        with self._lock:
            self.last_backup_written = False
            if is_unc_or_network_path(self.config_path) or is_link_or_junction(self.config_path):
                raise ValueError(f"Refusing to overwrite symlink/junction config file: {self.config_path}")
            self.config_path.parent.mkdir(parents=True, exist_ok=True)
            lock_path = self.config_path.with_name(self.config_path.name + ".lock")
            payload_data = copy.deepcopy(self.data)
            _strip_legacy_cut_keys(payload_data)
            with file_lock(lock_path, timeout_sec=10.0, poll_sec=0.02) as have_lock:
                if not have_lock:
                    raise TimeoutError(f"Timed out acquiring config lock {lock_path}")
                if is_unc_or_network_path(self.config_path) or is_link_or_junction(self.config_path):
                    raise ValueError(f"Refusing to overwrite symlink/junction config file: {self.config_path}")
                cur_stat = self._read_stat_key()
                if expected_stat_key is not None and cur_stat != expected_stat_key:
                    raise ValueError(
                        f"Config file changed concurrently on disk: {self.config_path}. Reload and retry."
                    )
                bak_bytes: bytes | None = None
                if self.config_path.is_file():
                    try:
                        existing = self.config_path.read_bytes()
                        if existing.strip():
                            parsed = json.loads(
                                existing.decode("utf-8-sig"),
                                parse_constant=_reject_json_constant,
                            )
                            if isinstance(parsed, dict):
                                norm_disk = self._normalize_data(parsed)
                                bak_bytes = existing
                                if merge_changed_keys and cur_stat != self._stat_key:
                                    payload_data = self._normalize_data(
                                        _merge_three_way(self._loaded_data_snapshot, payload_data, norm_disk)
                                    )
                    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError):
                        pass
                payload = json.dumps(payload_data, indent=2, allow_nan=False) + "\n"
                if bak_bytes is not None:
                    bak_path = _config_backup_path(self.config_path)
                    if not is_link_or_junction(bak_path):
                        atomic_write_bytes(bak_path, bak_bytes, mode=0o600)
                        self.last_backup_written = True
                atomic_write_text(self.config_path, payload, mode=0o600)
                self.data = copy.deepcopy(payload_data)
                self._loaded_data_snapshot = copy.deepcopy(payload_data)
                self.load_error = ""
                self._tool_bin_cache.clear()
                self._elan_cache.clear()
                self._stat_key = self._read_stat_key()

    @property
    def github_handle(self) -> str:
        with self._lock:
            raw = (os.environ.get("OMA_GITHUB_HANDLE") or self.data.get("github_handle") or "").strip()
        if raw.lower() in _PLACEHOLDER_HANDLES:
            return ""
        return raw

    @property
    def aggressiveness(self) -> str:
        with self._lock:
            val = (os.environ.get("LTS_AGGRESSIVENESS") or self.data.get("aggressiveness") or "balanced").strip().lower()
        return val if val in ("quiet", "balanced", "max") else "balanced"

    @property
    def pools(self) -> list[dict[str, Any]]:
        with self._lock:
            raw = self.data.get("pools")
            if not isinstance(raw, list) or not raw:
                return normalize_pools(None)
            return copy.deepcopy(raw)

    @property
    def worker_names(self) -> list[str]:
        out: list[str] = []
        for pool in self.pools:
            for w in pool.get("worker_names", []):
                out.append(normalize_worker_id(str(w), allow_empty=False))
        return out

    @property
    def worker_count(self) -> int:
        return len(self.worker_names)

    def worker_pool(self, worker: str) -> dict[str, Any] | None:
        try:
            w = normalize_worker_id(worker, allow_empty=False)
        except ValueError:
            return None
        for pool in self.pools:
            if w in pool.get("worker_names", []):
                return pool
        return None

    def worker_tier(self, worker: str) -> str:
        pool = self.worker_pool(worker)
        return str((pool or {}).get("tier") or "any")

    def worker_harness(self, worker: str) -> str:
        pool = self.worker_pool(worker)
        return str((pool or {}).get("harness") or "generic-mcp")

    def worker_model(self, worker: str) -> str:
        pool = self.worker_pool(worker)
        raw = str((pool or {}).get("model") or "default").strip()
        return raw or "default"

    def active_harnesses(self) -> list[str]:
        seen: list[str] = []
        for pool in self.pools:
            h = str(pool.get("harness") or "generic-mcp").strip().lower()
            if h and h not in seen:
                seen.append(h)
        return seen

    @property
    def armada_config(self) -> dict[str, Any]:
        with self._lock:
            sec = self.data.get("armada")
            return copy.deepcopy(sec) if isinstance(sec, dict) else _defaults_from_bounds("armada")

    @property
    def node_agent_config(self) -> dict[str, Any]:
        with self._lock:
            sec = self.data.get("node_agent")
            return copy.deepcopy(sec) if isinstance(sec, dict) else _defaults_from_bounds("node_agent")

    @property
    def cargo_pack_config(self) -> dict[str, Any]:
        with self._lock:
            sec = self.data.get("cargo_pack")
            return copy.deepcopy(sec) if isinstance(sec, dict) else _defaults_from_bounds("cargo_pack")

    def set_single_pool_workers(
        self,
        count: int,
        *,
        names: list[str] | None = None,
        harness: str | None = None,
        model: str | None = None,
        tier: str | None = None,
    ) -> None:
        """Replace/resize the single default pool cleanly."""
        with self._lock:
            pools = self.pools
            base = copy.deepcopy(pools[0]) if pools else copy.deepcopy(DEFAULT_POOL)
            base["workers"] = int(count)
            if names is not None:
                base["worker_names"] = list(names)
            else:
                base.pop("worker_names", None)
            if harness is not None:
                base["harness"] = harness
            if model is not None:
                base["model"] = model
            if tier is not None:
                base["tier"] = tier
            self.data["pools"] = normalize_pools([base])

    @property
    def is_submitters_auto(self) -> bool:
        with self._lock:
            sub = self.data.get("submission")
            if not isinstance(sub, dict) or "submitters" not in sub or sub.get("submitters") is None:
                return True
            raw = sub.get("submitters")
            return isinstance(raw, str) and raw.strip().lower() == "auto"

    def _known_remote_slot_count(self) -> int | None:
        """Return known remote slot capacity from `backend.nodes`/`backend.options`, or None if unspecified."""
        backend = self.data.get("backend")
        if not isinstance(backend, dict):
            return None
        total = 0
        found = False
        nodes = backend.get("nodes")
        if isinstance(nodes, list):
            for node in nodes:
                if not isinstance(node, dict):
                    continue
                tr = str(node.get("transport") or "").strip().lower()
                if tr not in ("ssh", "http"):
                    continue
                ms = node.get("max_slots")
                if _is_real_int(ms) and ms > 0:
                    total += ms
                    found = True
        if found:
            return total
        opts = backend.get("options")
        if isinstance(opts, dict):
            ms = opts.get("max_slots")
            if _is_real_int(ms) and ms > 0:
                return ms
        return None

    @property
    def submitter_auto_bounds(self) -> tuple[int, int]:
        with self._lock:
            backend = self.data.get("backend")
            provider = (
                str(backend.get("provider") or "local").strip().lower()
                if isinstance(backend, dict)
                else "local"
            )
            workers = max(1, int(self.worker_count))
            if provider == "local":
                res_cfg = self.data.get("resources") if isinstance(self.data.get("resources"), dict) else {}
                raw_slots = res_cfg.get("max_concurrent_compiles")
                if _is_real_int(raw_slots) and int(raw_slots) > 0:
                    local_slots = int(raw_slots)
                else:
                    try:
                        from .resources import compute_budget

                        local_slots = max(
                            1,
                            int(
                                compute_budget(
                                    self.aggressiveness,
                                    overrides=res_cfg,
                                ).max_concurrent_compiles
                            ),
                        )
                    except Exception:
                        local_slots = max(1, math.ceil(workers / 4))
                local_cap = max(1, min(MAX_SUBMITTERS, workers, local_slots))
                base = max(1, min(local_cap, math.ceil(workers / 6)))
                return (base, local_cap)
            remote_slots = self._known_remote_slot_count()
            hard_cap = max(1, min(MAX_SUBMITTERS, remote_slots)) if remote_slots is not None else MAX_SUBMITTERS
            base = max(1, min(hard_cap, math.ceil(workers / 4)))
            ceiling = max(base, min(hard_cap, workers))
            return (base, ceiling)

    @property
    def submitter_count(self) -> int:
        with self._lock:
            if self.is_submitters_auto:
                base, ceiling = self.submitter_auto_bounds
                es_path = self.paths.elastic_submitters_file
                if es_path.is_file() and not is_link_or_junction(es_path):
                    try:
                        data = json.loads(es_path.read_text(encoding="utf-8", errors="replace"))
                        if isinstance(data, dict) and _is_real_int(data.get("count")):
                            return max(base, min(ceiling, int(data["count"])))
                    except (OSError, ValueError, TypeError):
                        pass
                return base
            sub = self.data.get("submission")
            raw = sub.get("submitters") if isinstance(sub, dict) else None
            try:
                n = int(raw)
            except (TypeError, ValueError):
                n = 1
            return max(1, min(MAX_SUBMITTERS, n))

    @property
    def submitter_names(self) -> list[str]:
        return ["submitter" if i == 1 else f"submitter-{i}" for i in range(1, self.submitter_count + 1)]

    def _well_known_tool_paths(self, key: str, names: list[str]) -> list[Path]:
        cands: list[Path] = []
        low_names = {n.lower().removesuffix(".exe") for n in names if n}
        if key == "gh_bin":
            low_names.add("gh")
        elif key == "git_bin":
            low_names.add("git")
        elif key == "curl_bin":
            low_names.add("curl")

        if sys.platform == "darwin":
            mac_dirs = (Path("/opt/homebrew/bin"), Path("/usr/local/bin"), Path("/opt/local/bin"))
            for d in mac_dirs:
                for nm in sorted(low_names):
                    cands.append(d / nm)
        elif sys.platform == "win32":
            pf = os.environ.get("ProgramFiles", "") or r"C:\Program Files"
            pf86 = os.environ.get("ProgramFiles(x86)", "") or r"C:\Program Files (x86)"
            local_app = os.environ.get("LOCALAPPDATA", "")
            scoop_roots: list[Path] = []
            env_scoop = os.environ.get("SCOOP", "").strip()
            if env_scoop:
                scoop_roots.append(Path(_expand_path_str(env_scoop)))
            scoop_roots.append(Path.home() / "scoop")
            if "gh" in low_names:
                cands.extend(
                    [
                        Path(pf) / "GitHub CLI" / "gh.exe",
                        Path(pf86) / "GitHub CLI" / "gh.exe",
                        Path(r"C:\Program Files\GitHub CLI\gh.exe"),
                        Path(r"C:\Program Files (x86)\GitHub CLI\gh.exe"),
                    ]
                )
                if local_app:
                    cands.append(Path(local_app) / "Programs" / "GitHub CLI" / "gh.exe")
                for sr in scoop_roots:
                    cands.append(sr / "shims" / "gh.exe")
                    cands.append(sr / "apps" / "gh" / "current" / "bin" / "gh.exe")
            if "git" in low_names:
                cands.extend(
                    [
                        Path(pf) / "Git" / "cmd" / "git.exe",
                        Path(pf) / "Git" / "bin" / "git.exe",
                        Path(pf86) / "Git" / "cmd" / "git.exe",
                        Path(r"C:\Program Files\Git\cmd\git.exe"),
                        Path(r"C:\Program Files (x86)\Git\cmd\git.exe"),
                    ]
                )
                if local_app:
                    cands.append(Path(local_app) / "Programs" / "Git" / "cmd" / "git.exe")
                    cands.append(Path(local_app) / "Programs" / "Git" / "bin" / "git.exe")
                for sr in scoop_roots:
                    cands.append(sr / "shims" / "git.exe")
                    cands.append(sr / "apps" / "git" / "current" / "cmd" / "git.exe")
        return cands

    def _trusted_tool_value(self, key: str, raw_val: str) -> str:
        """Validate a configured `tools.*` value for UNC/relative-sep/link/trust safety."""
        val = str(raw_val or "").strip()
        if not val or _CONTROL_CHAR_RE.search(val) or "\x00" in val:
            return ""
        exp = _expand_path_str(val)
        if not exp or _CONTROL_CHAR_RE.search(exp) or "\x00" in exp:
            return ""
        if is_unc_or_network_path(val) or is_unc_or_network_path(exp):
            return ""
        default_name = _DEFAULT_TOOL_NAMES.get(key, "")
        is_default = bool(default_name and val.lower().removesuffix(".exe") == default_name)
        p = Path(exp).expanduser()
        has_sep = (os.sep in exp) or ("/" in exp)
        if (has_sep or key == "elan_home") and not p.is_absolute():
            return ""
        if is_unc_or_network_path(p) or (
            p.is_absolute()
            and (_path_has_link_component(p) if key == "elan_home" else is_link_or_junction(p))
        ):
            return ""
        if not is_default and not self.is_trusted_for_plugins():
            return ""
        return val

    def tool_bin(self, key: str, fallbacks: tuple[str, ...] = ()) -> str | None:
        with self._lock:
            tools_raw = self.data.get("tools")
            tools = tools_raw if isinstance(tools_raw, dict) else {}
            raw_configured = str(tools.get(key) or "").strip()
            configured = self._trusted_tool_value(key, raw_configured)
            can_cache = shutil.which is _ORIG_SHUTIL_WHICH
            cache_key = (
                key,
                configured,
                tuple(fallbacks),
                os.environ.get("PATH", ""),
                os.environ.get("PATHEXT", ""),
                sys.platform,
            )
            if can_cache and cache_key in self._tool_bin_cache:
                return self._tool_bin_cache[cache_key]
            is_linux = sys.platform.startswith("linux")
            candidates = [configured] if configured else []
            candidates.extend(fallbacks)
            result: str | None = None
            for cand in candidates:
                if not cand:
                    continue
                expanded = _expand_path_str(cand)
                if is_unc_or_network_path(cand) or is_unc_or_network_path(expanded):
                    continue
                if is_linux and _is_windows_exe_path(expanded):
                    continue
                p = Path(expanded).expanduser()
                if is_unc_or_network_path(p):
                    continue
                if p.is_absolute() or os.sep in expanded or "/" in expanded:
                    if not p.is_absolute():
                        continue
                    if is_link_or_junction(p):
                        continue
                    if p.is_file():
                        if is_linux and _is_windows_exe_path(p):
                            continue
                        if sys.platform == "win32" or os.access(p, os.X_OK):
                            result = str(p.resolve())
                            break
                        continue
                    found = which_no_cwd(expanded)
                    if found and not (is_linux and _is_windows_exe_path(found)):
                        if sys.platform == "win32" or os.access(found, os.X_OK):
                            result = found
                            break
                    continue
                found = which_no_cwd(expanded)
                if found and not (is_linux and _is_windows_exe_path(found)):
                    result = found
                    break
            if result is None:
                for fb_path in self._well_known_tool_paths(key, candidates):
                    if is_linux and _is_windows_exe_path(fb_path):
                        continue
                    if fb_path.is_file() and (sys.platform == "win32" or os.access(fb_path, os.X_OK)):
                        result = str(fb_path.resolve())
                        break
            if can_cache:
                self._tool_bin_cache[cache_key] = result
            return result

    def resolve_bash(self) -> str | None:
        with self._lock:
            tools_raw = self.data.get("tools")
            tools = tools_raw if isinstance(tools_raw, dict) else {}
            is_win = sys.platform == "win32"
            is_linux = sys.platform.startswith("linux")
            explicit = self._trusted_tool_value("bash_bin", str(tools.get("bash_bin") or ""))
            if explicit:
                expanded = _expand_path_str(explicit)
                p = Path(expanded).expanduser()
                resolved_explicit: str | None = None
                if p.is_absolute():
                    if not is_link_or_junction(p) and p.is_file() and (is_win or os.access(p, os.X_OK)):
                        resolved_explicit = str(p.resolve())
                    else:
                        w = which_no_cwd(expanded)
                        if w and (is_win or os.access(w, os.X_OK)):
                            resolved_explicit = w
                else:
                    w = which_no_cwd(expanded)
                    if w and (is_win or os.access(w, os.X_OK)):
                        resolved_explicit = w
                if resolved_explicit:
                    if is_win and is_wsl_bash_path(resolved_explicit):
                        pass
                    elif is_linux and _is_windows_exe_path(resolved_explicit):
                        pass
                    else:
                        return resolved_explicit

            found = which_no_cwd("bash")
            if found:
                if is_win and is_wsl_bash_path(found):
                    found = None
                elif is_linux and _is_windows_exe_path(found):
                    found = None
                else:
                    if is_win:
                        fp = Path(found)
                        par_name = fp.parent.name.lower()
                        # Map Scoop shim (<scoop>\shims\bash.exe) and Chocolatey shim (<choco>\bin\bash.exe)
                        if par_name == "shims":
                            scoop_bash = fp.parent.parent / "apps" / "git" / "current" / "usr" / "bin" / "bash.exe"
                            if (
                                not is_unc_or_network_path(scoop_bash)
                                and not is_wsl_bash_path(scoop_bash)
                                and not _path_has_link_component(scoop_bash)
                                and scoop_bash.is_file()
                            ):
                                return str(scoop_bash)
                        elif par_name == "bin" and fp.parent.parent.name.lower() != "usr":
                            choco_bash = fp.parent.parent / "tools" / "git" / "usr" / "bin" / "bash.exe"
                            if (
                                not is_unc_or_network_path(choco_bash)
                                and not is_wsl_bash_path(choco_bash)
                                and not _path_has_link_component(choco_bash)
                                and choco_bash.is_file()
                            ):
                                return str(choco_bash)
                            usr_sibling = fp.parent.parent / "usr" / "bin" / "bash.exe"
                            if (
                                not is_unc_or_network_path(usr_sibling)
                                and not is_wsl_bash_path(usr_sibling)
                                and not _path_has_link_component(usr_sibling)
                                and usr_sibling.is_file()
                            ):
                                return str(usr_sibling)
                    return found

        if is_win:
            # Derive Git Bash relative to trusted configured/discovered git.exe first
            with self._lock:
                tools_raw = self.data.get("tools")
                raw_cfg_git = str((tools_raw if isinstance(tools_raw, dict) else {}).get("git_bin") or "").strip()
                trusted_cfg_git = self._trusted_tool_value("git_bin", raw_cfg_git)
            git_bins: list[str] = []
            if trusted_cfg_git:
                exp_git = _expand_path_str(trusted_cfg_git)
                if not is_unc_or_network_path(trusted_cfg_git) and not is_unc_or_network_path(exp_git):
                    gp_cfg = Path(exp_git).expanduser()
                    if gp_cfg.is_absolute() and not _path_has_link_component(gp_cfg) and gp_cfg.is_file():
                        git_bins.append(str(gp_cfg))
            git_bin = self.tool_bin("git_bin", ("git",))
            if git_bin and git_bin not in git_bins:
                git_bins.append(git_bin)
            cands: list[Path] = []
            for gb in git_bins:
                raw_gp = Path(gb)
                for gp in (raw_gp, raw_gp.resolve()):
                    for root in (gp.parent.parent.parent, gp.parent.parent, gp.parent):
                        cands.append(root / "usr" / "bin" / "bash.exe")
                        cands.append(root / "bin" / "bash.exe")
                    if gp.parent.name.lower() == "shims":
                        scoop_base = gp.parent.parent
                        cands.append(scoop_base / "apps" / "git" / "current" / "usr" / "bin" / "bash.exe")
                        cands.append(scoop_base / "apps" / "git" / "current" / "bin" / "bash.exe")
            scoop_roots: list[Path] = []
            env_scoop = os.environ.get("SCOOP", "").strip()
            if env_scoop:
                scoop_roots.append(Path(_expand_path_str(env_scoop)))
            scoop_roots.append(Path.home() / "scoop")
            for sr in scoop_roots:
                cands.append(sr / "apps" / "git" / "current" / "usr" / "bin" / "bash.exe")
                cands.append(sr / "apps" / "git" / "current" / "bin" / "bash.exe")
            choco_root = os.environ.get("ChocolateyInstall", "").strip() or r"C:\ProgramData\chocolatey"
            cands.append(Path(choco_root) / "tools" / "git" / "usr" / "bin" / "bash.exe")
            cands.append(Path(choco_root) / "tools" / "git" / "bin" / "bash.exe")
            local_app = os.environ.get("LOCALAPPDATA", "")
            if local_app:
                cands.append(Path(local_app) / "Programs" / "Git" / "usr" / "bin" / "bash.exe")
                cands.append(Path(local_app) / "Programs" / "Git" / "bin" / "bash.exe")
            pf = os.environ.get("ProgramFiles", "") or r"C:\Program Files"
            pf86 = os.environ.get("ProgramFiles(x86)", "") or r"C:\Program Files (x86)"
            sys_drive = os.environ.get("SystemDrive", "C:") or "C:"
            cands.extend(
                [
                    Path(pf) / "Git" / "usr" / "bin" / "bash.exe",
                    Path(pf) / "Git" / "bin" / "bash.exe",
                    Path(pf86) / "Git" / "usr" / "bin" / "bash.exe",
                    Path(pf86) / "Git" / "bin" / "bash.exe",
                    Path(r"C:\Program Files\Git\usr\bin\bash.exe"),
                    Path(r"C:\Program Files\Git\bin\bash.exe"),
                    Path(r"C:\Program Files (x86)\Git\bin\bash.exe"),
                    Path(f"{sys_drive}\\msys64\\usr\\bin\\bash.exe"),
                    Path(r"C:\msys64\usr\bin\bash.exe"),
                    Path(r"C:\tools\msys64\usr\bin\bash.exe"),
                ]
            )
            seen_c: set[str] = set()
            for c in cands:
                ck = os.path.normcase(str(c))
                if ck in seen_c:
                    continue
                seen_c.add(ck)
                if (
                    not is_unc_or_network_path(c)
                    and not is_wsl_bash_path(c)
                    and not _path_has_link_component(c)
                    and c.is_file()
                ):
                    return str(c)
            # Never fall through to rejected WSL System32\bash.exe on native Windows
            return None

        return found

    def resolve_ssh_keygen(self) -> str | None:
        found = which_no_cwd("ssh-keygen")
        if found:
            return found
        if sys.platform == "win32":
            bash = self.resolve_bash()
            cands: list[Path] = []
            if bash:
                bp = Path(bash).resolve()
                cands.append(bp.parent.parent / "usr" / "bin" / "ssh-keygen.exe")
                cands.append(bp.parent / "ssh-keygen.exe")
            cands.extend(
                [
                    Path(r"C:\Windows\System32\OpenSSH\ssh-keygen.exe"),
                    Path(r"C:\Program Files\Git\usr\bin\ssh-keygen.exe"),
                ]
            )
            for c in cands:
                if c.is_file():
                    return str(c)
        return None

    def resolve_ssh_key_path(self) -> Path | None:
        with self._lock:
            sub_raw = self.data.get("submission")
            sub = sub_raw if isinstance(sub_raw, dict) else {}
            raw = str(sub.get("ssh_key_path") or "").strip()
            ws_root = self.paths.root
        if not raw:
            return None
        if _CONTROL_CHAR_RE.search(raw) or "\x00" in raw or is_unc_or_network_path(raw):
            return None
        expanded = _expand_path_str(raw)
        if _CONTROL_CHAR_RE.search(expanded) or "\x00" in expanded or is_unc_or_network_path(expanded):
            return None
        ok_raw, _ = is_safe_ssh_key_path(raw)
        if not ok_raw:
            return None
        p = Path(expanded).expanduser()
        cand = p if p.is_absolute() else (ws_root / p)
        ok_cand, _ = is_safe_ssh_key_path(cand)
        if not ok_cand:
            return None
        return cand.resolve()

    def ensure_tool_shims(
        self,
        *,
        shim_dir: Path | None = None,
        create: bool = True,
        path_env: str | None = None,
    ) -> Path | None:
        """Materialize small OS shims (`python3` across OSes, `timeout` -> `gtimeout` on macOS) for oma.sh."""
        bdir = shim_dir if shim_dir is not None else self.paths.bin_dir
        self.last_shims_changed = False
        if is_unc_or_network_path(bdir) or is_link_or_junction(bdir):
            raise ValueError(f"Refusing to use symlink/junction or UNC shim directory: {bdir}")
        desired: dict[str, str] = {}

        if sys.platform == "win32":
            py_exe = resolve_console_python()
            if py_exe:
                py_posix = Path(py_exe).resolve().as_posix()
                msys_norm = (
                    "_lts_fix_msys_c() {\n"
                    '  local _s="$1" _out="" _pre="" _q="" _d="" _tail="" _rest=""\n'
                    "  while [[ $_s =~ ([\\\"\\'])/([a-zA-Z])/ ]]; do\n"
                    '    _pre="${_s%%"${BASH_REMATCH[0]}"*}"\n'
                    '    _q="${BASH_REMATCH[1]}"\n'
                    '    _d="${BASH_REMATCH[2]}"\n'
                    '    _tail="${_s#*"${BASH_REMATCH[0]}"}"\n'
                    '    _rest="${_tail%%"${_q}"*}"\n'
                    '    if [[ -n $_rest && -d "/${_d,,}" && -e "${_d^^}:/${_rest}" ]]; then\n'
                    '      _out+="${_pre}${_q}${_d^^}:/"\n'
                    "    else\n"
                    '      _out+="${_pre}${_q}/${_d}/"\n'
                    "    fi\n"
                    '    _s="$_tail"\n'
                    "  done\n"
                    '  _LTS_FIXED="${_out}${_s}"\n'
                    "}\n"
                    "_lts_fix_msys_lines() {\n"
                    '  local _s="$1" _line="" _out="" _first=1 _d=""\n'
                    "  while IFS= read -r _line || [[ -n $_line ]]; do\n"
                    "    if [[ $_line =~ ^/([a-zA-Z])/(.*)$ ]]; then\n"
                    '      _d="${BASH_REMATCH[1]}"\n'
                    '      if [[ -d "/${_d,,}" ]]; then\n'
                    '        _line="${_d^^}:/${BASH_REMATCH[2]}"\n'
                    "      fi\n"
                    "    fi\n"
                    '    if (( _first )); then _out="$_line"; _first=0; else _out+=$' + "'\\n'" + r'"$_line"; fi' + "\n"
                    '  done <<< "$_s"\n'
                    '  _LTS_FIXED="$_out"\n'
                    "}\n"
                    "_lts_args=()\n"
                    "_lts_changed=0\n"
                    "_lts_in_opts=1\n"
                    "_lts_expect_c=0\n"
                    "_lts_skip_opt_val=0\n"
                    'for _lts_a in "$@"; do\n'
                    "  if (( _lts_skip_opt_val )); then\n"
                    "    _lts_skip_opt_val=0\n"
                    "  elif (( _lts_expect_c )); then\n"
                    "    _lts_expect_c=0\n"
                    "    _lts_in_opts=0\n"
                    "    if [[ $_lts_a =~ [\\\"\\']/[a-zA-Z]/ ]]; then\n"
                    '      _lts_fix_msys_c "$_lts_a"\n'
                    '      if [[ $_LTS_FIXED != "$_lts_a" ]]; then\n'
                    '        _lts_a="$_LTS_FIXED"\n'
                    "        _lts_changed=1\n"
                    "      fi\n"
                    "    fi\n"
                    "  else\n"
                    "    if (( _lts_in_opts )); then\n"
                    '      if [[ $_lts_a == "--" ]]; then\n'
                    "        _lts_in_opts=0\n"
                    '      elif [[ $_lts_a == "-X" || $_lts_a == "-W" || $_lts_a == "--check-hash-based-pycs" ]]; then\n'
                    "        _lts_skip_opt_val=1\n"
                    '      elif [[ $_lts_a == "-c" || $_lts_a =~ ^-[a-zA-Z]*c$ ]]; then\n'
                    "        _lts_expect_c=1\n"
                    "      elif [[ $_lts_a != -* ]]; then\n"
                    "        _lts_in_opts=0\n"
                    "      fi\n"
                    "    fi\n"
                    "    if [[ $_lts_a == *$'\\n'* && $_lts_a =~ (^|$'\\n')/[a-zA-Z]/ ]]; then\n"
                    '      _lts_fix_msys_lines "$_lts_a"\n'
                    '      if [[ $_LTS_FIXED != "$_lts_a" ]]; then\n'
                    '        _lts_a="$_LTS_FIXED"\n'
                    "        _lts_changed=1\n"
                    "      fi\n"
                    "    fi\n"
                    "  fi\n"
                    '  _lts_args+=("$_lts_a")\n'
                    "done\n"
                    'if (( _lts_changed )); then set -- "${_lts_args[@]}"; fi\n'
                )
                fast_upstream_win = (
                    'if [[ -n ${LTS_OMA_FAST_UPSTREAM_URL:-} ]]; then\n'
                    '  _lts_fu_url="$LTS_OMA_FAST_UPSTREAM_URL"\n'
                    '  _lts_fu_rem="${LTS_OMA_FAST_UPSTREAM_REMOTE:-upstream}"\n'
                    '  _lts_fu_in_opts=1 _lts_fu_skip=0 _lts_fu_expect_c=0 _lts_fu_after_c=0 _lts_fu_fetch_idx=-1\n'
                    '  _lts_fu_has_url=0 _lts_fu_has_oma_ref=0 _lts_fu_has_depth=0 _lts_fu_has_filter=0\n'
                    '  _lts_fu_in=("$@")\n'
                    '  for _lts_fu_i in "${!_lts_fu_in[@]}"; do\n'
                    '    _lts_fu_a="${_lts_fu_in[$_lts_fu_i]}"\n'
                    '    if (( _lts_fu_skip )); then _lts_fu_skip=0; continue; fi\n'
                    '    if (( _lts_fu_expect_c )); then _lts_fu_expect_c=0; _lts_fu_after_c=1; continue; fi\n'
                    '    if (( _lts_fu_after_c )); then\n'
                    '      _lts_fu_after_c=0\n'
                    '      if [[ $_lts_fu_a == "fetch" ]]; then _lts_fu_fetch_idx=$_lts_fu_i; else break; fi\n'
                    '      continue\n'
                    '    fi\n'
                    '    if (( _lts_fu_in_opts )); then\n'
                    '      case "$_lts_fu_a" in\n'
                    '        --) break ;;\n'
                    '        -X|-W|--check-hash-based-pycs) _lts_fu_skip=1 ;;\n'
                    '        -c) _lts_fu_expect_c=1; _lts_fu_in_opts=0 ;;\n'
                    '        -[a-zA-Z]*c) _lts_fu_expect_c=1; _lts_fu_in_opts=0 ;;\n'
                    '        -*) ;;\n'
                    '        *) break ;;\n'
                    '      esac\n'
                    '      continue\n'
                    '    fi\n'
                    '    if (( _lts_fu_fetch_idx >= 0 )); then\n'
                    '      [[ $_lts_fu_a == "$_lts_fu_url" ]] && _lts_fu_has_url=1\n'
                    '      [[ $_lts_fu_a == +refs/heads/main:refs/oma/* ]] && _lts_fu_has_oma_ref=1\n'
                    '      [[ $_lts_fu_a == "--depth" || $_lts_fu_a == --depth=* ]] && _lts_fu_has_depth=1\n'
                    '      [[ $_lts_fu_a == "--filter" || $_lts_fu_a == --filter=* ]] && _lts_fu_has_filter=1\n'
                    '    fi\n'
                    '  done\n'
                    '  if (( _lts_fu_fetch_idx >= 0 && _lts_fu_has_url && _lts_fu_has_oma_ref )); then\n'
                    '    _lts_fu_out=()\n'
                    '    for _lts_fu_i in "${!_lts_fu_in[@]}"; do\n'
                    '      _lts_fu_a="${_lts_fu_in[$_lts_fu_i]}"\n'
                    '      if (( _lts_fu_i == _lts_fu_fetch_idx )); then\n'
                    '        _lts_fu_out+=("$_lts_fu_a")\n'
                    '        if [[ ${LTS_OMA_FAST_UPSTREAM_SHALLOW:-0} == 1 && $_lts_fu_has_depth == 0 ]]; then _lts_fu_out+=("--depth=1"); fi\n'
                    '        if [[ ${LTS_OMA_FAST_UPSTREAM_BLOBLESS:-0} == 1 && $_lts_fu_has_filter == 0 ]]; then _lts_fu_out+=("--filter=blob:none"); fi\n'
                    '      elif (( _lts_fu_i > _lts_fu_fetch_idx )) && [[ $_lts_fu_a == "$_lts_fu_url" ]]; then\n'
                    '        _lts_fu_out+=("$_lts_fu_rem")\n'
                    '      else\n'
                    '        _lts_fu_out+=("$_lts_fu_a")\n'
                    '      fi\n'
                    '    done\n'
                    '    set -- "${_lts_fu_out[@]}"\n'
                    '  fi\n'
                    'fi\n'
                )
                desired["python3"] = (
                    "#!/usr/bin/env bash\n"
                    "unset PYTHONHOME PYTHONPATH\n"
                    + msys_norm
                    + fast_upstream_win
                    + f'exec {shlex.quote(py_posix)} -s -X utf8 "$@"\n'
                )
        else:
            if sys.version_info >= (3, 10) and sys.executable:
                py_exec = str(Path(sys.executable).resolve())
                fast_upstream_posix = (
                    'if [ -n "${LTS_OMA_FAST_UPSTREAM_URL:-}" ]; then\n'
                    '  _lts_fu_url="$LTS_OMA_FAST_UPSTREAM_URL"\n'
                    '  _lts_fu_rem="${LTS_OMA_FAST_UPSTREAM_REMOTE:-upstream}"\n'
                    '  _lts_fu_in_opts=1; _lts_fu_skip=0; _lts_fu_expect_c=0; _lts_fu_after_c=0; _lts_fu_fetch_idx=-1\n'
                    '  _lts_fu_has_url=0; _lts_fu_has_oma_ref=0; _lts_fu_has_depth=0; _lts_fu_has_filter=0; _lts_fu_i=0\n'
                    '  for _lts_fu_a in "$@"; do\n'
                    '    if [ "$_lts_fu_skip" -eq 1 ]; then _lts_fu_skip=0; _lts_fu_i=$((_lts_fu_i + 1)); continue; fi\n'
                    '    if [ "$_lts_fu_expect_c" -eq 1 ]; then _lts_fu_expect_c=0; _lts_fu_after_c=1; _lts_fu_i=$((_lts_fu_i + 1)); continue; fi\n'
                    '    if [ "$_lts_fu_after_c" -eq 1 ]; then\n'
                    '      _lts_fu_after_c=0\n'
                    '      if [ "$_lts_fu_a" = "fetch" ]; then _lts_fu_fetch_idx=$_lts_fu_i; else break; fi\n'
                    '      _lts_fu_i=$((_lts_fu_i + 1)); continue\n'
                    '    fi\n'
                    '    if [ "$_lts_fu_in_opts" -eq 1 ]; then\n'
                    '      case "$_lts_fu_a" in\n'
                    '        --) break ;;\n'
                    '        -X|-W|--check-hash-based-pycs) _lts_fu_skip=1 ;;\n'
                    '        -c|-[a-zA-Z]*c) _lts_fu_expect_c=1; _lts_fu_in_opts=0 ;;\n'
                    '        -*) ;;\n'
                    '        *) break ;;\n'
                    '      esac\n'
                    '      _lts_fu_i=$((_lts_fu_i + 1)); continue\n'
                    '    fi\n'
                    '    if [ "$_lts_fu_fetch_idx" -ge 0 ]; then\n'
                    '      [ "$_lts_fu_a" = "$_lts_fu_url" ] && _lts_fu_has_url=1\n'
                    '      case "$_lts_fu_a" in\n'
                    '        +refs/heads/main:refs/oma/*) _lts_fu_has_oma_ref=1 ;;\n'
                    '        --depth|--depth=*) _lts_fu_has_depth=1 ;;\n'
                    '        --filter|--filter=*) _lts_fu_has_filter=1 ;;\n'
                    '      esac\n'
                    '    fi\n'
                    '    _lts_fu_i=$((_lts_fu_i + 1))\n'
                    '  done\n'
                    '  if [ "$_lts_fu_fetch_idx" -ge 0 ] && [ "$_lts_fu_has_url" -eq 1 ] && [ "$_lts_fu_has_oma_ref" -eq 1 ]; then\n'
                    '    _lts_fu_n=$#; _lts_fu_i=0\n'
                    '    while [ "$_lts_fu_i" -lt "$_lts_fu_n" ]; do\n'
                    '      _lts_fu_a=$1; shift\n'
                    '      if [ "$_lts_fu_i" -eq "$_lts_fu_fetch_idx" ]; then\n'
                    '        set -- "$@" "$_lts_fu_a"\n'
                    '        [ "${LTS_OMA_FAST_UPSTREAM_SHALLOW:-0}" = "1" ] && [ "$_lts_fu_has_depth" -eq 0 ] && set -- "$@" "--depth=1"\n'
                    '        [ "${LTS_OMA_FAST_UPSTREAM_BLOBLESS:-0}" = "1" ] && [ "$_lts_fu_has_filter" -eq 0 ] && set -- "$@" "--filter=blob:none"\n'
                    '      elif [ "$_lts_fu_i" -gt "$_lts_fu_fetch_idx" ] && [ "$_lts_fu_a" = "$_lts_fu_url" ]; then\n'
                    '        set -- "$@" "$_lts_fu_rem"\n'
                    '      else\n'
                    '        set -- "$@" "$_lts_fu_a"\n'
                    '      fi\n'
                    '      _lts_fu_i=$((_lts_fu_i + 1))\n'
                    '    done\n'
                    '  fi\n'
                    'fi\n'
                )
                desired["python3"] = (
                    "#!/bin/sh\n"
                    "unset PYTHONHOME PYTHONPATH\n"
                    + fast_upstream_posix
                    + f'exec {shlex.quote(py_exec)} -s -X utf8 "$@"\n'
                )
            if sys.platform == "darwin" and not (
                which_no_cwd("timeout", path=path_env) if path_env is not None else which_no_cwd("timeout")
            ):
                gtimeout = (
                    which_no_cwd("gtimeout", path=path_env) if path_env is not None else which_no_cwd("gtimeout")
                )
                if not gtimeout:
                    for cand_gt in (
                        Path("/opt/homebrew/bin/gtimeout"),
                        Path("/usr/local/bin/gtimeout"),
                        Path("/opt/local/bin/gtimeout"),
                    ):
                        if cand_gt.is_file() and os.access(cand_gt, os.X_OK):
                            gtimeout = str(cand_gt)
                            break
                if gtimeout:
                    desired["timeout"] = f'#!/bin/sh\nexec {shlex.quote(gtimeout)} "$@"\n'

        if not desired:
            return None

        if not create:
            if bdir.is_dir() and all(
                not is_link_or_junction(bdir / name)
                and (bdir / name).is_file()
                and (sys.platform == "win32" or os.access(bdir / name, os.X_OK))
                for name in desired
            ):
                return bdir
            return None

        changed = False

        def _write_shim(path: Path, content: str) -> None:
            nonlocal changed
            if is_link_or_junction(path):
                raise ValueError(f"Refusing to overwrite symlink/junction shim: {path}")
            if path.is_file():
                try:
                    existing = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    existing = None
                if existing == content:
                    if sys.platform != "win32":
                        try:
                            st = os.lstat(path)
                            if (st.st_mode & 0o111) != 0o111:
                                os.chmod(path, 0o755)
                                changed = True
                        except OSError:
                            pass
                    return
            atomic_write_text(path, content, mode=0o755)
            changed = True

        bdir.mkdir(parents=True, exist_ok=True)
        if is_link_or_junction(bdir):
            raise ValueError(f"Refusing to use symlink/junction shim directory: {bdir}")
        for name, content in desired.items():
            _write_shim(bdir / name, content)
        self.last_shims_changed = changed
        return bdir

    def resolve_elan_env(self, *, clean_secrets: bool = False) -> dict[str, str]:
        with self._lock:
            env = build_clean_subprocess_env(os.environ) if clean_secrets else os.environ.copy()
            tools_raw = self.data.get("tools")
            tools = tools_raw if isinstance(tools_raw, dict) else {}
            raw_elan = str(tools.get("elan_home") or "").strip()
            safe_elan = self._trusted_tool_value("elan_home", raw_elan)
            trusted_git = self._trusted_tool_value("git_bin", str(tools.get("git_bin") or ""))
            trusted_gh = self._trusted_tool_value("gh_bin", str(tools.get("gh_bin") or ""))
            trusted_curl = self._trusted_tool_value("curl_bin", str(tools.get("curl_bin") or ""))
            is_win = sys.platform == "win32"
            lake_names = ("lake.exe", "lake") if is_win else ("lake",)

            can_cache = shutil.which is _ORIG_SHUTIL_WHICH
            cache_key = (
                safe_elan,
                trusted_git,
                trusted_gh,
                trusted_curl,
                env.get("ELAN_HOME", ""),
                env.get("PATH", ""),
                str(Path.home()),
                sys.platform,
            )
            if can_cache and cache_key in self._elan_cache:
                elan_home_cached, prepend_cached = self._elan_cache[cache_key]
                prepend = list(prepend_cached)
                if elan_home_cached:
                    env["ELAN_HOME"] = elan_home_cached
            else:
                def _dir_has_lake(bin_dir: Path) -> bool:
                    if is_unc_or_network_path(bin_dir) or _path_has_link_component(bin_dir):
                        return False
                    for nm in lake_names:
                        cand_f = bin_dir / nm
                        try:
                            if cand_f.is_file() and (is_win or os.access(cand_f, os.X_OK)):
                                return True
                        except OSError:
                            continue
                    return False

                def _normalize_elan_home(raw: str) -> Path | None:
                    s = str(raw or "").strip()
                    if not s or _CONTROL_CHAR_RE.search(s) or "\x00" in s:
                        return None
                    if is_unc_or_network_path(s):
                        return None
                    expanded = _expand_path_str(s)
                    if not expanded or _CONTROL_CHAR_RE.search(expanded) or "\x00" in expanded:
                        return None
                    if is_unc_or_network_path(expanded):
                        return None
                    p = Path(expanded).expanduser()
                    if is_unc_or_network_path(p) or not p.is_absolute():
                        return None
                    if _path_has_link_component(p):
                        return None
                    try:
                        if p.name.lower() == "bin" and (_dir_has_lake(p) or not (p / "bin").is_dir()):
                            p = p.parent
                    except OSError:
                        pass
                    if is_unc_or_network_path(p) or _path_has_link_component(p):
                        return None
                    return p

                raw_candidates: list[str] = [
                    safe_elan,
                    str(env.get("ELAN_HOME") or ""),
                    str(Path.home() / ".elan"),
                ]
                norm_candidates: list[Path] = []
                seen_cands: set[str] = set()
                for raw in raw_candidates:
                    np = _normalize_elan_home(raw)
                    if np is None:
                        continue
                    key = os.path.normcase(str(np))
                    if key in seen_cands:
                        continue
                    seen_cands.add(key)
                    norm_candidates.append(np)

                chosen_elan: Path | None = None
                for cand in norm_candidates:
                    if _dir_has_lake(cand / "bin"):
                        chosen_elan = cand
                        break
                if chosen_elan is None:
                    for cand in norm_candidates:
                        try:
                            if cand.is_dir():
                                chosen_elan = cand
                                break
                        except OSError:
                            continue

                prepend = []
                elan_home_val: str | None = None
                if chosen_elan is not None:
                    try:
                        resolved_elan = chosen_elan.resolve()
                        elan_home_val = None if is_unc_or_network_path(resolved_elan) else str(resolved_elan)
                    except (OSError, RuntimeError):
                        elan_home_val = str(chosen_elan)
                    if elan_home_val:
                        env["ELAN_HOME"] = elan_home_val
                        prepend.append(str(Path(elan_home_val) / "bin"))

                existing_norm = {
                    os.path.normcase(os.path.normpath(p)).rstrip("\\/")
                    for p in env.get("PATH", "").split(os.pathsep)
                    if p
                }
                for key, default_name, trusted_cfg_tool in (
                    ("git_bin", "git", trusted_git),
                    ("gh_bin", "gh", trusted_gh),
                    ("curl_bin", "curl", trusted_curl),
                ):
                    is_explicit = (
                        bool(trusted_cfg_tool)
                        and trusted_cfg_tool.lower().removesuffix(".exe") != default_name
                    )
                    resolved_tool = self.tool_bin(key, (default_name,))
                    if not resolved_tool:
                        continue
                    tool_dir = str(Path(resolved_tool).parent)
                    tool_dir_norm = os.path.normcase(os.path.normpath(tool_dir)).rstrip("\\/")
                    if _is_os_system_dir(tool_dir):
                        continue
                    if is_explicit or tool_dir_norm not in existing_norm:
                        prepend.append(tool_dir)
                if can_cache:
                    self._elan_cache[cache_key] = (elan_home_val, list(prepend))

            existing_parts = [p for p in env.get("PATH", "").split(os.pathsep) if p]
            append_parts: list[str] = []
            if sys.platform == "darwin":
                for hb in ("/opt/homebrew/bin", "/usr/local/bin", "/opt/local/bin"):
                    if Path(hb).is_dir():
                        append_parts.append(hb)

            new_parts: list[str] = []
            for p in prepend + existing_parts + append_parts:
                if p and p not in new_parts:
                    new_parts.append(p)
            env["PATH"] = os.pathsep.join(new_parts)
            return env

    def resolve_lake(self, env: dict[str, str] | None = None) -> str | None:
        e = env if env is not None else self.resolve_elan_env()
        return which_no_cwd("lake", path=e.get("PATH"))

    def resolve_oma_env(
        self,
        fc_dir: Path,
        *,
        bash_bin: str | None = None,
        disable_auto_send: bool = False,
        create_shims: bool = True,
        shim_dir: Path | None = None,
        clear_credentials: bool = False,
        agent: str = "",
        model: str = "",
    ) -> dict[str, str]:
        """Build clean environment for invoking upstream `tools/oma.sh` across all OSes."""
        env = self.resolve_elan_env(clean_secrets=clear_credentials)
        if clear_credentials:
            for k in list(env.keys()):
                if k.upper() in ("OMA_SUBMIT", "OMA_SSH_KEY"):
                    env.pop(k, None)
        prepend: list[str] = []
        resolved_shim_dir = self.ensure_tool_shims(shim_dir=shim_dir, create=create_shims, path_env=env.get("PATH"))
        if resolved_shim_dir is not None:
            prepend.append(str(resolved_shim_dir))
        if sys.platform == "win32":
            b = bash_bin or self.resolve_bash()
            if b:
                bp = Path(b).resolve()
                # Ensure POSIX tools (awk/sed/grep) in Git\usr\bin are on PATH
                usr_bin = bp.parent if bp.parent.name.lower() == "bin" and bp.parent.parent.name.lower() == "usr" else (bp.parent.parent / "usr" / "bin")
                if usr_bin.is_dir():
                    prepend.append(str(usr_bin))
        if prepend:
            parts = [p for p in env.get("PATH", "").split(os.pathsep) if p]
            merged: list[str] = []
            for p in prepend + parts:
                if p and p not in merged:
                    merged.append(p)
            env["PATH"] = os.pathsep.join(merged)

        env["OMA_FC"] = fc_dir.resolve().as_posix() if sys.platform == "win32" else str(fc_dir.resolve())
        if disable_auto_send:
            env.setdefault("OMA_GIT_TIMEOUT", "90")
        else:
            env.setdefault("OMA_GIT_TIMEOUT", "240")
            env.setdefault("OMA_HINT_SECONDS", "15")
        with self._lock:
            sub_raw = self.data.get("submission")
            sub = copy.deepcopy(sub_raw) if isinstance(sub_raw, dict) else {}
        if not clear_credentials:
            env["OMA_SUBMIT"] = str(sub.get("mode", "site"))
            try:
                from .http_util import resolve_github_git_env

                env = resolve_github_git_env(self, base_env=env)
            except Exception:
                pass
        if disable_auto_send:
            env["OMA_BATCH"] = "1"
            env["OMA_FIRST_SEND"] = "0"
            env["OMA_BATCH_MAX"] = "999999"
            env["OMA_BATCH_MINUTES"] = "999999"
        if not clear_credentials:
            ssh_key = self.resolve_ssh_key_path()
            if ssh_key is not None:
                env["OMA_SSH_KEY"] = ssh_key.as_posix() if sys.platform == "win32" else str(ssh_key)
        sandbox = str(sub.get("oma_sandbox") or "auto").strip().lower()
        if sandbox in ("on", "off"):
            env["OMA_SANDBOX"] = sandbox
        if not clear_credentials:
            def _clean_credit(val: str) -> str:
                return re.sub(r"[^A-Za-z0-9_.,:+/@-]", "", str(val or "").strip())[:80]

            eff_agent = _clean_credit(agent)
            if not eff_agent:
                prev_a = _clean_credit(env.get("OMA_AGENT", ""))
                if prev_a and prev_a.lower() != "unknown":
                    eff_agent = prev_a
                else:
                    harnesses = sorted({h for h in self.active_harnesses() if h})
                    eff_agent = _clean_credit(harnesses[0] if len(harnesses) == 1 else "lts-fleet") or "lts-fleet"
            eff_model = _clean_credit(model)
            if not eff_model:
                prev_m = _clean_credit(env.get("OMA_MODEL", ""))
                if prev_m and prev_m.lower() != "unknown":
                    eff_model = prev_m
                else:
                    pool_models = sorted(
                        {
                            str(p.get("model") or "").strip()
                            for p in self.pools
                            if isinstance(p, dict)
                            and str(p.get("model") or "").strip()
                            and str(p.get("model") or "").strip().lower() != "default"
                        }
                    )
                    if len(pool_models) == 1:
                        eff_model = _clean_credit(pool_models[0]) or "lts-fleet"
                    elif pool_models:
                        eff_model = _clean_credit("+".join(pool_models[:3])) or "lts-fleet"
                    else:
                        eff_model = "lts-fleet"
            env["OMA_AGENT"] = eff_agent
            env["OMA_MODEL"] = eff_model
        return env


def effective_fallback_local(cfg_or_data: FleetConfig | dict[str, Any]) -> bool:
    """Return the canonical `fallback_local` setting shared by backend, hygiene, and MCP."""
    data = cfg_or_data.data if isinstance(cfg_or_data, FleetConfig) else cfg_or_data
    if not isinstance(data, dict):
        return True
    bcfg = data.get("backend")
    if not isinstance(bcfg, dict):
        return True
    options = bcfg.get("options") if isinstance(bcfg.get("options"), dict) else {}
    if isinstance(options.get("fallback_local"), bool):
        return options["fallback_local"]
    if isinstance(bcfg.get("fallback_local"), bool):
        return bcfg["fallback_local"]
    return True


def backend_uses_local_compute(cfg_or_data: FleetConfig | dict[str, Any]) -> bool:
    """Return True if the configured backend may execute compiles or verifications locally."""
    data = cfg_or_data.data if isinstance(cfg_or_data, FleetConfig) else cfg_or_data
    if not isinstance(data, dict):
        return True
    bcfg = data.get("backend")
    if not isinstance(bcfg, dict):
        return True
    raw_provider = bcfg.get("provider")
    provider = str(raw_provider if raw_provider is not None else "").strip().lower()
    if provider in ("", "local"):
        return True
    fallback_local = effective_fallback_local(data)
    if fallback_local:
        return True
    if provider == "hybrid":
        nodes = bcfg.get("nodes")
        if nodes is None or not isinstance(nodes, list):
            return True
        if not nodes:
            return fallback_local
        for node in nodes:
            if not isinstance(node, dict):
                continue
            raw_transport = node.get("transport")
            if raw_transport is None or (isinstance(raw_transport, str) and not raw_transport.strip()):
                return True
            if isinstance(raw_transport, str) and raw_transport.strip().lower() == "local":
                return True
    return False
